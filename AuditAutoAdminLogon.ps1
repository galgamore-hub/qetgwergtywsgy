#Requires -Version 5.1
<#
.SYNOPSIS
    Audits every layer that can set, override, or silently break the
    AutoAdminLogon registry value, on the local device and across the tenant.

.DESCRIPTION
    AutoAdminLogon lives at:
        HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon

    There is no single native GPO/CSP named "AutoAdminLogon", so it is almost
    always set indirectly via one of:
        * Group Policy Preferences -> Registry item (on-prem AD)
        * An Intune custom OMA-URI / configuration profile
        * An Intune platform script or proactive-remediation script
        * A manual/imaging-time registry write

    Several other settings can ALSO override or break autologon even when the
    key is set to "1":
        * LegalNoticeText / LegalNoticeCaption  (logon banner -> blocks autologon)
        * DisableCAD                            (Ctrl+Alt+Del requirement)
        * ForceAutoLogon                        (forces re-logon behaviour)
        * AutoLogonCount                        (autologon expires after N logons)
        * DontDisplayLastUserName               (suppresses username prefill -> breaks autologon)

    This script inspects all of those. It reports:
        1. The live Winlogon values on this device (and security flags).
        2. The applied resultant policy (gpresult / RSoP) and which GPO set what.
        3. Every on-prem AD GPO whose settings reference these values (RSAT).
        4. Every Intune config profile / admin template / settings-catalog policy
           / platform script / remediation that references these values (Graph).

.PARAMETER LocalOnly
    Inspect only this machine (Winlogon values + RSoP). Skips AD GPO enumeration
    and the Intune/Graph tenant query. No authentication prompts.

.PARAMETER SkipADGPO
    Skip on-prem Active Directory GPO enumeration even if RSAT/domain is present.

.PARAMETER SkipIntune
    Skip the Intune/Graph tenant query (no Graph sign-in).

.PARAMETER ReportPath
    Optional folder. If supplied, writes gpresult HTML and a findings CSV there.

.EXAMPLE
    .\Audit-AutoAdminLogon.ps1
    Full audit: local + on-prem GPO (if available) + Intune (will prompt for Graph).

.EXAMPLE
    .\Audit-AutoAdminLogon.ps1 -LocalOnly
    Just this device's resultant state, no sign-in.

.EXAMPLE
    .\Audit-AutoAdminLogon.ps1 -ReportPath C:\Temp\AALAudit
    Full audit, plus gpresult.html and findings.csv saved to the folder.

.NOTES
    Run elevated for complete RSoP (computer-scope gpresult/secedit need admin).
    Intune query needs the Microsoft.Graph PowerShell SDK and the delegated
    scope DeviceManagementConfiguration.Read.All (and ...ManagedDevices.Read.All
    to read script bodies).
#>

[CmdletBinding()]
param(
    [switch]$LocalOnly,
    [switch]$SkipADGPO,
    [switch]$SkipIntune,
    [string]$ReportPath
)

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'

# Strings we hunt for everywhere. "AutoAdminLogon" is the primary target;
# the rest are values that influence or break it.
$Keywords = @(
    'AutoAdminLogon',
    'DefaultPassword',
    'DefaultUserName',
    'DefaultDomainName',
    'ForceAutoLogon',
    'AutoLogonCount',
    'DisableCAD',
    'LegalNoticeText',
    'LegalNoticeCaption',
    'Winlogon'
)

# Master findings list (everything that touches autologon ends up here).
$Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param(
        [string]$Source,   # Local / RSoP / AD-GPO / Intune
        [string]$Object,   # GPO name, profile name, value name, etc.
        [string]$Setting,
        [string]$Value,
        [ValidateSet('Info','Warning','Risk')] [string]$Level = 'Info',
        [string]$Notes
    )
    $Findings.Add([pscustomobject]@{
        Source  = $Source
        Object  = $Object
        Setting = $Setting
        Value   = $Value
        Level   = $Level
        Notes   = $Notes
    })
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

$IsAdmin = ([Security.Principal.WindowsPrincipal]`
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin) {
    Write-Warning 'Not elevated. Computer-scope RSoP (gpresult/secedit) may be incomplete. Re-run as Administrator for full coverage.'
}

if ($ReportPath -and -not (Test-Path -LiteralPath $ReportPath)) {
    New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
}

# ===========================================================================
# 1. LOCAL WINLOGON STATE  (what is actually in effect right now)
# ===========================================================================
Write-Section '1. Local Winlogon values (live resultant state)'

$WinlogonPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$PolicySystem = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

$winlogonValues = [ordered]@{
    'AutoAdminLogon'     = Get-RegValue $WinlogonPath 'AutoAdminLogon'
    'ForceAutoLogon'     = Get-RegValue $WinlogonPath 'ForceAutoLogon'
    'AutoLogonCount'     = Get-RegValue $WinlogonPath 'AutoLogonCount'
    'DefaultUserName'    = Get-RegValue $WinlogonPath 'DefaultUserName'
    'DefaultDomainName'  = Get-RegValue $WinlogonPath 'DefaultDomainName'
    'DefaultPassword'    = Get-RegValue $WinlogonPath 'DefaultPassword'
    'DisableCAD'         = Get-RegValue $WinlogonPath 'DisableCAD'
    'LegalNoticeText'    = Get-RegValue $WinlogonPath 'LegalNoticeText'
    'LegalNoticeCaption' = Get-RegValue $WinlogonPath 'LegalNoticeCaption'
}

foreach ($k in $winlogonValues.Keys) {
    $v = $winlogonValues[$k]
    # Mask the password in console output
    if ($k -eq 'DefaultPassword') {
        $display = if ($null -eq $v -or $v -eq '') { '<not set>' } else { '<present — masked>' }
    } else {
        $display = if ($null -eq $v -or $v -eq '') { '<not set>' } else { $v }
    }
    Write-Host ('  {0,-20} : {1}' -f $k, $display)
}

# Policy-applied mirror (security options land here, set by GPO/Intune).
$policySystemValues = [ordered]@{
    'DisableCAD'              = Get-RegValue $PolicySystem 'DisableCAD'
    'LegalNoticeText'         = Get-RegValue $PolicySystem 'LegalNoticeText'
    'LegalNoticeCaption'      = Get-RegValue $PolicySystem 'LegalNoticeCaption'
    'DontDisplayLastUserName' = Get-RegValue $PolicySystem 'DontDisplayLastUserName'
}
Write-Host ''
Write-Host '  Policy-applied (HKLM\...\Policies\System) — set by GPO/Intune security options:' -ForegroundColor Gray
foreach ($k in $policySystemValues.Keys) {
    $v = $policySystemValues[$k]
    $display = if ($null -eq $v -or $v -eq '') { '<not set>' } else { $v }
    Write-Host ('  {0,-24} : {1}' -f $k, $display)
}

# --- Interpret the local state -------------------------------------------
$aal = [string]$winlogonValues['AutoAdminLogon']
if ($aal -eq '1') {
    Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'AutoAdminLogon' -Value '1' -Level 'Risk' `
        -Notes 'Automatic logon is ENABLED on this device.'
} elseif ($aal -eq '0' -or $aal -eq '') {
    Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'AutoAdminLogon' -Value $aal -Level 'Info' `
        -Notes 'Automatic logon is disabled / not set.'
}

if ($winlogonValues['DefaultPassword']) {
    Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'DefaultPassword' -Value '<present>' -Level 'Risk' `
        -Notes 'A plaintext password is stored in the registry. Anyone with local read access can retrieve it. Use LSA secrets/Sysinternals Autologon or remove.'
}

# Note: Sysinternals Autologon stores the password in LSA secrets, not here.
# Checking HKLM:\SECURITY\Policy\Secrets\DefaultPassword requires SYSTEM privileges.
Add-Finding -Source 'Local' -Object 'HKLM:\SECURITY\Policy\Secrets' `
    -Setting 'DefaultPassword (LSA)' -Value '<requires SYSTEM>' -Level 'Info' `
    -Notes 'Sysinternals Autologon stores the password in LSA secrets, not in the Winlogon key above. Run as SYSTEM (e.g. PsExec -s) to inspect that location.'

# Things that OVERRIDE or BREAK autologon even when AutoAdminLogon=1
$legalText = [string]$winlogonValues['LegalNoticeText'] + [string]$policySystemValues['LegalNoticeText']
$legalCap  = [string]$winlogonValues['LegalNoticeCaption'] + [string]$policySystemValues['LegalNoticeCaption']
if ($legalText -or $legalCap) {
    Add-Finding -Source 'Local' -Object 'Logon banner' -Setting 'LegalNoticeText/Caption' -Value '<set>' -Level 'Warning' `
        -Notes 'A logon banner is configured. This OVERRIDES autologon — Windows will stop at the banner and require Enter, so AutoAdminLogon will not complete unattended.'
}

$rawCount = $winlogonValues['AutoLogonCount']
if ($null -ne $rawCount) {
    $countVal = [string]$rawCount
    if ($countVal -eq '0') {
        Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'AutoLogonCount' -Value '0' -Level 'Warning' `
            -Notes 'AutoLogonCount is 0 — autologon has expired/been consumed. Windows cleared DefaultPassword when the count hit zero. Re-enable by resetting AutoAdminLogon=1 and the credentials.'
    } else {
        Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'AutoLogonCount' -Value $countVal -Level 'Warning' `
            -Notes 'Autologon is limited to a fixed number of logons; it will self-disable (and clear DefaultPassword) when the count reaches zero.'
    }
}

if ([string]$winlogonValues['ForceAutoLogon'] -eq '1') {
    Add-Finding -Source 'Local' -Object $WinlogonPath -Setting 'ForceAutoLogon' -Value '1' -Level 'Info' `
        -Notes 'ForceAutoLogon is on — the user is logged back on automatically after logoff.'
}

# DontDisplayLastUserName suppresses the username prefill and breaks autologon
# unless DefaultUserName is explicitly set.
if ([string]$policySystemValues['DontDisplayLastUserName'] -eq '1') {
    Add-Finding -Source 'Local' -Object $PolicySystem -Setting 'DontDisplayLastUserName' -Value '1' -Level 'Warning' `
        -Notes 'DontDisplayLastUserName=1 suppresses the username prefill at the logon screen. Autologon will fail unless DefaultUserName is explicitly set in Winlogon.'
}

# ===========================================================================
# 2. RESULTANT SET OF POLICY  (which applied GPO set the values?)
# ===========================================================================
Write-Section '2. Applied policy (gpresult / RSoP)'

try {
    $rsopXml = if ($ReportPath) { Join-Path $ReportPath 'rsop.xml' } else { Join-Path $env:TEMP 'aal_rsop.xml' }
    & gpresult /scope computer /x $rsopXml /f 2>$null | Out-Null

    if ($ReportPath) {
        $rsopHtml = Join-Path $ReportPath 'gpresult.html'
        & gpresult /h $rsopHtml /f 2>$null | Out-Null
        Write-Host "  RSoP HTML written: $rsopHtml" -ForegroundColor Gray
    }

    if (Test-Path -LiteralPath $rsopXml) {
        $raw = Get-Content -LiteralPath $rsopXml -Raw

        # Applied computer GPOs (names) for context
        [xml]$rsop = $raw
        $computerResults = $rsop.Rsop.ComputerResults
        if (-not $computerResults) {
            Write-Warning '  RSoP XML contains no ComputerResults — run elevated for full computer-scope policy.'
        }
        $appliedGpos = $computerResults.GPO |
            Where-Object { $_.Enabled -eq 'true' -or $_.Enabled -eq $true } |
            Select-Object -ExpandProperty Name -ErrorAction SilentlyContinue
        if ($appliedGpos) {
            Write-Host '  Applied computer GPOs:' -ForegroundColor Gray
            $appliedGpos | ForEach-Object { Write-Host "    - $_" }
        }

        $hit = $false
        foreach ($kw in $Keywords) {
            if ($raw -match [regex]::Escape($kw)) {
                $hit = $true
                Write-Host ("  RSoP references: {0}" -f $kw) -ForegroundColor Yellow
                Add-Finding -Source 'RSoP' -Object 'Resultant policy (computer)' -Setting $kw -Value '<referenced>' -Level 'Warning' `
                    -Notes 'Found in the resultant policy XML. Cross-reference with the applied GPO list above to find the source.'
            }
        }
        if (-not $hit) {
            Write-Host '  No autologon-related strings found in the resultant policy.' -ForegroundColor Green
        }
        if (-not $ReportPath) { Remove-Item -LiteralPath $rsopXml -Force -ErrorAction SilentlyContinue }
    } else {
        Write-Warning '  gpresult produced no output (try elevated).'
    }
} catch {
    Write-Warning "  RSoP collection failed: $($_.Exception.Message)"
}

# ===========================================================================
# 3. ON-PREM ACTIVE DIRECTORY GPOs  (search every GPO's settings)
# ===========================================================================
if (-not $LocalOnly -and -not $SkipADGPO) {
    Write-Section '3. On-prem AD Group Policy Objects'

    $inDomain = $false
    try { $inDomain = (Get-CimInstance Win32_ComputerSystem).PartOfDomain } catch {}

    if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
        Write-Host '  GroupPolicy RSAT module not installed — skipping AD GPO search.' -ForegroundColor Gray
        Write-Host '    (Install: Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0)' -ForegroundColor DarkGray
    } elseif (-not $inDomain) {
        Write-Host '  This device is not domain-joined (Entra-only?) — skipping AD GPO search.' -ForegroundColor Gray
    } else {
        try {
            Import-Module GroupPolicy -ErrorAction Stop
            $gpos = Get-GPO -All
            $total = $gpos.Count
            Write-Host ("  Scanning {0} GPO(s) for autologon-related settings (this may take a while)..." -f $total)
            $found = 0
            $i = 0
            foreach ($gpo in $gpos) {
                $i++
                Write-Progress -Activity 'Scanning AD GPOs' -Status $gpo.DisplayName -PercentComplete (($i / $total) * 100)
                try {
                    $report = Get-GPOReport -Guid $gpo.Id -ReportType Xml
                } catch { continue }
                $matched = $Keywords | Where-Object { $report -match [regex]::Escape($_) }
                if ($matched) {
                    $found++
                    $matchList = ($matched | Sort-Object -Unique) -join ', '
                    Write-Host ("  [MATCH] {0}  ->  {1}" -f $gpo.DisplayName, $matchList) -ForegroundColor Yellow
                    $level = if ($matched -contains 'AutoAdminLogon') { 'Risk' } else { 'Warning' }
                    Add-Finding -Source 'AD-GPO' -Object $gpo.DisplayName -Setting $matchList -Value $gpo.Id -Level $level `
                        -Notes 'GPO report references autologon-related settings. Open in GPMC -> Settings to see exact value & where it is linked.'
                }
            }
            Write-Progress -Activity 'Scanning AD GPOs' -Completed
            if ($found -eq 0) {
                Write-Host '  No GPO references any autologon-related setting.' -ForegroundColor Green
            }
        } catch {
            Write-Warning "  AD GPO search failed: $($_.Exception.Message)"
        }
    }
}

# ===========================================================================
# 4. INTUNE / ENTRA TENANT  (Microsoft Graph)
# ===========================================================================
if (-not $LocalOnly -and -not $SkipIntune) {
    Write-Section '4. Intune tenant policies (Microsoft Graph)'

    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        Write-Host '  Microsoft.Graph SDK not installed — skipping tenant query.' -ForegroundColor Gray
        Write-Host '    (Install: Install-Module Microsoft.Graph -Scope CurrentUser)' -ForegroundColor DarkGray
    } else {
        try {
            Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
            Write-Host '  Connecting to Graph (delegated, read-only)...' -ForegroundColor Gray
            Connect-MgGraph -Scopes 'DeviceManagementConfiguration.Read.All','DeviceManagementManagedDevices.Read.All' -NoWelcome -ErrorAction Stop

            function Invoke-GraphGetAll {
                param([string]$Uri)
                $results = @()
                $next = $Uri
                while ($next) {
                    $resp = Invoke-MgGraphRequest -Method GET -Uri $next -ErrorAction Stop
                    # Collection endpoints return { value: [...], @odata.nextLink: ... }
                    # Single-object endpoints return the object directly (no 'value' key)
                    if ($null -ne $resp.value) {
                        $results += $resp.value
                    } elseif ($resp -is [hashtable] -or $resp -is [System.Management.Automation.PSCustomObject]) {
                        $results += $resp
                    }
                    $next = $resp.'@odata.nextLink'
                }
                return $results
            }

            function Test-GraphMatch {
                param($Object, [string]$Source, [string]$NameProp = 'displayName')
                $json = $Object | ConvertTo-Json -Depth 25 -Compress
                $matched = $Keywords | Where-Object { $json -match [regex]::Escape($_) }
                if ($matched) {
                    $name = $Object.$NameProp
                    if (-not $name) { $name = $Object.name }
                    if (-not $name) { $name = $Object.id }
                    $matchList = ($matched | Sort-Object -Unique) -join ', '
                    $level = if ($matched -contains 'AutoAdminLogon') { 'Risk' } else { 'Warning' }
                    Write-Host ("  [MATCH] {0}: {1}  ->  {2}" -f $Source, $name, $matchList) -ForegroundColor Yellow
                    Add-Finding -Source 'Intune' -Object ("{0}: {1}" -f $Source, $name) -Setting $matchList -Value $Object.id -Level $level `
                        -Notes "Intune $Source references autologon-related settings."
                    return $true
                }
                return $false
            }

            $base = 'https://graph.microsoft.com/v1.0/deviceManagement'
            $beta = 'https://graph.microsoft.com/beta/deviceManagement'
            $any  = $false

            # 4a. Classic device configuration profiles (incl. custom OMA-URI)
            Write-Host '  - Device configuration profiles (incl. custom OMA-URI)...' -ForegroundColor Gray
            $deviceConfigs = try { Invoke-GraphGetAll "$base/deviceConfigurations" } catch {
                Write-Warning "    DeviceConfigurations query failed: $($_.Exception.Message)"; @()
            }
            foreach ($p in $deviceConfigs) {
                if (Test-GraphMatch -Object $p -Source 'DeviceConfig') { $any = $true }
            }

            # 4b. Administrative templates (group policy configurations) + values
            Write-Host '  - Administrative templates (group policy configurations)...' -ForegroundColor Gray
            $gpConfigs = try { Invoke-GraphGetAll "$base/groupPolicyConfigurations" } catch {
                Write-Warning "    GroupPolicyConfigurations query failed: $($_.Exception.Message)"; @()
            }
            foreach ($g in $gpConfigs) {
                $vals = try {
                    Invoke-GraphGetAll "$base/groupPolicyConfigurations/$($g.id)/definitionValues?`$expand=definition,presentationValues"
                } catch {
                    Write-Warning "    DefinitionValues for '$($g.displayName)' failed: $($_.Exception.Message)"; @()
                }
                $combined = [pscustomobject]@{ displayName = $g.displayName; id = $g.id; values = $vals }
                if (Test-GraphMatch -Object $combined -Source 'AdminTemplate') { $any = $true }
            }

            # 4c. Settings catalog
            Write-Host '  - Settings catalog policies...' -ForegroundColor Gray
            $catalogPolicies = try { Invoke-GraphGetAll "$beta/configurationPolicies" } catch {
                Write-Warning "    ConfigurationPolicies query failed: $($_.Exception.Message)"; @()
            }
            foreach ($c in $catalogPolicies) {
                $settings = try {
                    Invoke-GraphGetAll "$beta/configurationPolicies/$($c.id)/settings"
                } catch {
                    Write-Warning "    Settings for policy '$($c.name)' failed: $($_.Exception.Message)"; @()
                }
                $combined = [pscustomobject]@{ name = $c.name; id = $c.id; settings = $settings }
                if (Test-GraphMatch -Object $combined -Source 'SettingsCatalog' -NameProp 'name') { $any = $true }
            }

            # 4d. Platform scripts (decode body and grep)
            Write-Host '  - Platform PowerShell scripts...' -ForegroundColor Gray
            $platformScripts = try { Invoke-GraphGetAll "$base/deviceManagementScripts" } catch {
                Write-Warning "    DeviceManagementScripts query failed: $($_.Exception.Message)"; @()
            }
            foreach ($s in $platformScripts) {
                try {
                    $full = Invoke-MgGraphRequest -Method GET -Uri "$base/deviceManagementScripts/$($s.id)"
                    $body = if ($full.scriptContent) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($full.scriptContent)) } else { '' }
                    $combined = [pscustomobject]@{ displayName = $s.displayName; id = $s.id; body = $body }
                    if (Test-GraphMatch -Object $combined -Source 'PlatformScript') { $any = $true }
                } catch {
                    Write-Warning "    Script body fetch for '$($s.displayName)' failed: $($_.Exception.Message)"
                }
            }

            # 4e. Proactive remediations (decode detection + remediation bodies)
            Write-Host '  - Proactive remediation scripts...' -ForegroundColor Gray
            $healthScripts = try { Invoke-GraphGetAll "$beta/deviceHealthScripts" } catch {
                Write-Warning "    DeviceHealthScripts query failed: $($_.Exception.Message)"; @()
            }
            foreach ($h in $healthScripts) {
                try {
                    $full = Invoke-MgGraphRequest -Method GET -Uri "$beta/deviceHealthScripts/$($h.id)"
                    $det = if ($full.detectionScriptContent)   { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($full.detectionScriptContent)) }   else { '' }
                    $rem = if ($full.remediationScriptContent) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($full.remediationScriptContent)) } else { '' }
                    $combined = [pscustomobject]@{ displayName = $h.displayName; id = $h.id; detection = $det; remediation = $rem }
                    if (Test-GraphMatch -Object $combined -Source 'Remediation') { $any = $true }
                } catch {
                    Write-Warning "    Remediation body fetch for '$($h.displayName)' failed: $($_.Exception.Message)"
                }
            }

            if (-not $any) {
                Write-Host '  No Intune policy or script references any autologon-related setting.' -ForegroundColor Green
            }

            Disconnect-MgGraph | Out-Null
        } catch {
            Write-Warning "  Intune/Graph query failed: $($_.Exception.Message)"
        }
    }
}

# ===========================================================================
# 5. SUMMARY
# ===========================================================================
Write-Section '5. Summary'

if ($Findings.Count -eq 0) {
    Write-Host '  Nothing of interest found.' -ForegroundColor Green
} else {
    $Findings |
        Sort-Object @{ Expression = { @('Risk','Warning','Info').IndexOf($_.Level) } }, Source |
        Format-Table Source, Level, Object, Setting, Value -AutoSize -Wrap | Out-Host

    Write-Host ''
    Write-Host '  Detail:' -ForegroundColor Cyan
    foreach ($f in $Findings) {
        $color = switch ($f.Level) { 'Risk' {'Red'} 'Warning' {'Yellow'} default {'Gray'} }
        Write-Host ("  [{0}] {1} / {2}: {3}" -f $f.Level, $f.Source, $f.Object, $f.Notes) -ForegroundColor $color
    }

    if ($ReportPath) {
        $csv = Join-Path $ReportPath 'AutoAdminLogon-findings.csv'
        $Findings | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host "  Findings exported: $csv" -ForegroundColor Gray
    }
}

Write-Host ''
Write-Host '  Note: there is no native GPO/CSP literally named "AutoAdminLogon".' -ForegroundColor DarkGray
Write-Host '  If the value is set but no policy/script above claims it, it was most' -ForegroundColor DarkGray
Write-Host '  likely written manually or during imaging (check your Autopilot/' -ForegroundColor DarkGray
Write-Host '  provisioning steps and any one-off setup scripts).' -ForegroundColor DarkGray
