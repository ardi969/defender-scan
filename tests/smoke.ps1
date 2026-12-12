<#
.SYNOPSIS
    Smoke test defender-scan.ps1 — cmdlet Defender dimock, jadi bisa
    jalan di pwsh Linux/macOS tanpa Windows.
.EXAMPLE
    pwsh -File tests/smoke.ps1
#>
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'defender-scan.ps1'
$now = [datetime]'2026-12-12 10:00:00'

$script:passed = 0
$script:failed = 0
function Assert {
    param([bool]$Condition, [string]$Name)
    if ($Condition) {
        $script:passed++
        Write-Host "ok   - $Name"
    } else {
        $script:failed++
        Write-Host "FAIL - $Name"
    }
}

# --- mock cmdlet Defender ---
$global:MockCalls = @()
$global:MockAvEnabled = $true
$global:MockRtEnabled = $true
$global:MockSigUpdated = [datetime]'2026-12-12 06:00:00'
$global:MockThreatActive = $false

function Get-MpComputerStatus {
    [pscustomobject]@{
        AntivirusEnabled            = $global:MockAvEnabled
        RealTimeProtectionEnabled   = $global:MockRtEnabled
        BehaviorMonitorEnabled      = $true
        IsTamperProtected           = $true
        AMRunningMode               = 'Normal'
        AntivirusSignatureVersion   = '1.423.123.0'
        AntivirusSignatureLastUpdated = $global:MockSigUpdated
        QuickScanStartTime          = [datetime]'2026-12-12 09:00:00'
        QuickScanEndTime            = [datetime]'2026-12-12 09:04:00'
        FullScanStartTime           = $null
        FullScanEndTime             = $null
    }
}
function Start-MpScan {
    param([string]$ScanType, [string]$ScanPath)
    $global:MockCalls += "Start-MpScan:$ScanType`:$ScanPath"
}
function Update-MpSignature {
    $global:MockCalls += 'Update-MpSignature'
}
function Get-MpThreat {
    @(
        [pscustomobject]@{ ThreatID = 2147519003; ThreatName = 'Trojan:Win32/Contoh.A'
                           SeverityID = 5; IsActive = $global:MockThreatActive }
        [pscustomobject]@{ ThreatID = 2147519004; ThreatName = 'PUA:Win32/ContohB'
                           SeverityID = 1; IsActive = $false }
    )
}
function Get-MpThreatDetection {
    @(
        [pscustomobject]@{
            ThreatID = 2147519004; InitialDetectionTime = [datetime]'2026-11-01 08:00:00'
            ActionSuccess = $true; ThreatStatusID = 3; ProcessName = ''
            Resources = @('file:_C:\Users\Hamdan\Downloads\pua.exe')
        }
        [pscustomobject]@{
            ThreatID = 2147519003; InitialDetectionTime = [datetime]'2026-12-11 21:30:00'
            ActionSuccess = $true; ThreatStatusID = 3; ProcessName = 'jahat.exe'
            Resources = @('file:_C:\Temp\jahat.exe', 'process:_1234')
        }
        [pscustomobject]@{
            ThreatID = 999; InitialDetectionTime = [datetime]'2026-12-10 12:00:00'
            ActionSuccess = $false; ThreatStatusID = 0; ProcessName = ''
            Resources = @()
        }
    )
}

. $scriptPath

# --- severity ---
Assert ((Get-SeverityName 1) -eq 'Low') 'severity 1 = Low'
Assert ((Get-SeverityName 2) -eq 'Moderate') 'severity 2 = Moderate'
Assert ((Get-SeverityName 4) -eq 'High') 'severity 4 = High'
Assert ((Get-SeverityName 5) -eq 'Severe') 'severity 5 = Severe'
Assert ((Get-SeverityName 99) -eq 'Unknown') 'severity tak dikenal = Unknown'

# --- status sehat ---
$status = Get-DefenderStatus -Now $now
Assert ($status.AntivirusEnabled -and $status.RealTimeProtectionEnabled) 'status: AV + real-time aktif'
Assert ($status.SignatureVersion -eq '1.423.123.0') 'status: versi signature'
Assert ($status.SignatureAgeDays -eq 0.2) 'status: umur signature 0,2 hari'
Assert ($status.Warnings.Count -eq 0) 'status sehat: tanpa peringatan'
Assert ($status.QuickScanEnd -eq '2026-12-12 09:04:00') 'status: quick scan terakhir'
Assert ($null -eq $status.FullScanEnd) 'status: full scan belum pernah = null'

# --- status bermasalah ---
$global:MockAvEnabled = $false
$global:MockRtEnabled = $false
$global:MockSigUpdated = [datetime]'2026-12-01 10:00:00'
$bad = Get-DefenderStatus -Now $now
Assert ($bad.Warnings.Count -eq 3) 'status buruk: 3 peringatan (AV, real-time, signature basi)'
$global:MockAvEnabled = $true
$global:MockRtEnabled = $true
$global:MockSigUpdated = [datetime]'2026-12-12 06:00:00'

# --- riwayat threat ---
$history = @(Get-ThreatHistory -Limit 10 -SinceDays 0 -Now $now)
Assert ($history.Count -eq 3) 'riwayat: 3 deteksi'
Assert ($history[0].ThreatName -eq 'Trojan:Win32/Contoh.A') 'riwayat: terbaru dulu + nama dari Get-MpThreat'
Assert ($history[0].Severity -eq 'Severe') 'riwayat: severity Severe'
Assert ($history[0].Resources -like '*jahat.exe*process*') 'riwayat: resources digabung'
Assert ($history[1].ThreatName -eq '(tidak dikenal)') 'riwayat: ThreatID tak dikenal ditandai'
Assert ($history[2].Severity -eq 'Low') 'riwayat: severity Low'
Assert (@(Get-ThreatHistory -Limit 2 -Now $now).Count -eq 2) 'riwayat: -Limit 2'
Assert (@(Get-ThreatHistory -Limit 0 -Now $now).Count -eq 3) 'riwayat: -Limit 0 = semua'
Assert (@(Get-ThreatHistory -SinceDays 7 -Now $now).Count -eq 2) 'riwayat: -SinceDays 7 menyaring yang lama'

# --- main: tanpa scan, bersih ---
$outcome = Invoke-DefenderScanMain -Type None -Now $now
Assert ($outcome.ExitCode -eq 0) 'main None bersih: exit 0'
Assert ($null -eq $outcome.Result.Scan) 'main None: tidak ada scan'
Assert ($outcome.Result.Summary.ThreatsShown -eq 3) 'main None: ringkasan 3 threat'
Assert ($outcome.Result.Summary.ActiveThreats -eq 0) 'main None: 0 threat aktif'

# --- main: threat aktif -> exit 1 ---
$global:MockThreatActive = $true
$outcome = Invoke-DefenderScanMain -Type None -Now $now
Assert ($outcome.ExitCode -eq 1) 'main threat aktif: exit 1'
Assert ($outcome.Result.Summary.ActiveThreats -eq 1) 'main threat aktif: terhitung 1'
$global:MockThreatActive = $false

# --- main: AV mati -> exit 1 ---
$global:MockAvEnabled = $false
$outcome = Invoke-DefenderScanMain -Type None -Now $now
Assert ($outcome.ExitCode -eq 1) 'main AV mati: exit 1'
$global:MockAvEnabled = $true

# --- main: quick scan + update signature (urutan update dulu) ---
$global:MockCalls = @()
$outcome = Invoke-DefenderScanMain -Type Quick -UpdateFirst -Now $now
Assert ($outcome.ExitCode -eq 0) 'main Quick: exit 0'
Assert ($global:MockCalls.Count -eq 2) 'main Quick: 2 panggilan cmdlet'
Assert ($global:MockCalls[0] -eq 'Update-MpSignature') 'main Quick: update signature dulu'
Assert ($global:MockCalls[1] -eq 'Start-MpScan:QuickScan:') 'main Quick: Start-MpScan QuickScan'
Assert ($outcome.Result.Scan.SignaturesUpdated) 'main Quick: SignaturesUpdated tercatat'

# --- main: custom scan folder nyata (temp) ---
$global:MockCalls = @()
$outcome = Invoke-DefenderScanMain -Type Custom -Path $PSScriptRoot -Now $now
Assert ($outcome.ExitCode -eq 0) 'main Custom: exit 0'
Assert ($global:MockCalls[0] -eq "Start-MpScan:CustomScan:$PSScriptRoot") 'main Custom: path diteruskan'

# --- salah pakai -> exit 2 ---
Assert ((Invoke-DefenderScanMain -Type Custom -Now $now).ExitCode -eq 2) 'Custom tanpa ScanPath: exit 2'
Assert ((Invoke-DefenderScanMain -Type Custom -Path '/tidak/ada/folder/ini' -Now $now).ExitCode -eq 2) 'Custom path hilang: exit 2'
Assert ((Invoke-DefenderScanMain -Type Quick -Path $PSScriptRoot -Now $now).ExitCode -eq 2) 'ScanPath tanpa Custom: exit 2'
Assert ((Invoke-DefenderScanMain -Type None -Limit -1 -Now $now).ExitCode -eq 2) 'ThreatLimit negatif: exit 2'
Assert ((Invoke-DefenderScanMain -Type None -Since -1 -Now $now).ExitCode -eq 2) 'SinceDays negatif: exit 2'

# --- JSON + CSV ---
$outcome = Invoke-DefenderScanMain -Type None -Now $now
$json = Show-Result -Result $outcome.Result -Json | Out-String
$parsed = $json | ConvertFrom-Json
Assert ($parsed.Status.SignatureVersion -eq '1.423.123.0') 'JSON: status terbaca'
Assert (@($parsed.Threats).Count -eq 3) 'JSON: 3 threat'
Assert ($parsed.Summary.ActiveThreats -eq 0) 'JSON: ringkasan terbaca'

$csvPath = Join-Path ([System.IO.Path]::GetTempPath()) "defender-scan-smoke-$PID.csv"
try {
    Show-Result -Result $outcome.Result -CsvPath $csvPath -QuietMode | Out-Null
    $rows = @(Import-Csv $csvPath)
    Assert ($rows.Count -eq 3) 'CSV: 3 baris threat'
    Assert ($rows[0].ThreatName -eq 'Trojan:Win32/Contoh.A') 'CSV: baris pertama threat terbaru'
} finally {
    Remove-Item $csvPath -ErrorAction SilentlyContinue
}

# --- subprocess tanpa mock (hanya di luar Windows): exit 2 + pesan jelas ---
if ([System.Environment]::OSVersion.Platform -ne 'Win32NT') {
    $pwsh = (Get-Process -Id $PID).Path
    $output = & $pwsh -NoProfile -File $scriptPath -ScanType None 2>&1 | Out-String
    Assert ($LASTEXITCODE -eq 2) 'subprocess tanpa cmdlet Defender: exit 2'
    Assert ($output -like '*Microsoft Defender*') 'subprocess: pesan menyebut Microsoft Defender'
}

Write-Host ''
Write-Host "$($script:passed) lolos, $($script:failed) gagal"
if ($script:failed -gt 0) { exit 1 }
exit 0
