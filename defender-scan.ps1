<#
.SYNOPSIS
    Jalankan scan Windows Defender dari CLI, lalu tampilkan status +
    riwayat threat dalam ringkasan yang enak dibaca.
.DESCRIPTION
    Membungkus cmdlet Defender bawaan Windows (modul Defender):
    Get-MpComputerStatus untuk status, Start-MpScan untuk scan,
    Update-MpSignature untuk update definisi, serta Get-MpThreatDetection
    + Get-MpThreat untuk riwayat deteksi (nama + severity threat
    digabungkan dari Get-MpThreat berdasarkan ThreatID).

    Default-nya menjalankan Quick Scan, lalu menampilkan status sesudah
    scan (antivirus/real-time protection aktif atau tidak, versi + umur
    signature, scan terakhir) dan threat terakhir yang terdeteksi.
    Peringatan ditampilkan kalau antivirus atau real-time protection
    mati, atau signature sudah lebih dari 3 hari tidak diperbarui.

    Script ini tidak menghapus/mengarantina apa pun sendiri — tindakan
    terhadap threat tetap keputusan Defender sesuai pengaturannya.
.PARAMETER ScanType
    Quick (default), Full, Custom (butuh -ScanPath), atau None
    (hanya status + riwayat, tanpa scan).
.PARAMETER ScanPath
    Folder/file yang di-scan; wajib untuk -ScanType Custom.
.PARAMETER UpdateSignatures
    Update definisi Defender (Update-MpSignature) sebelum scan.
.PARAMETER ThreatLimit
    Jumlah deteksi terakhir yang ditampilkan (default 10, 0 = semua).
.PARAMETER SinceDays
    Hanya tampilkan deteksi dalam N hari terakhir (default 0 = semua).
.PARAMETER AsJson
    Tampilkan hasil (status + scan + threat) sebagai JSON.
.PARAMETER ExportCsv
    Simpan daftar threat ke file CSV.
.PARAMETER Quiet
    Hanya tampilkan ringkasan satu baris (kecuali dengan -AsJson).
.EXAMPLE
    .\defender-scan.ps1
    Quick Scan, lalu status + 10 deteksi terakhir.
.EXAMPLE
    .\defender-scan.ps1 -ScanType None
    Tanpa scan — cek status Defender + riwayat threat saja.
.EXAMPLE
    .\defender-scan.ps1 -ScanType Custom -ScanPath C:\Users\Hamdan\Downloads -UpdateSignatures
    Update definisi dulu, lalu scan folder Downloads.
.EXAMPLE
    .\defender-scan.ps1 -ScanType None -SinceDays 30 -AsJson
    Status + deteksi 30 hari terakhir sebagai JSON (buat script lain).
.NOTES
    Exit code: 0 OK (tidak ada threat aktif, perlindungan menyala) /
    1 ada threat aktif atau antivirus/real-time protection mati /
    2 error (salah pakai, cmdlet Defender tidak tersedia, scan gagal).
    Butuh Windows dengan Microsoft Defender; scan Full bisa lama.
    Start-MpScan menunggu sampai scan selesai sebelum script lanjut.
#>
[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Full', 'Custom', 'None')]
    [string]$ScanType = 'Quick',
    [string]$ScanPath,
    [switch]$UpdateSignatures,
    [int]$ThreatLimit = 10,
    [int]$SinceDays = 0,
    [switch]$AsJson,
    [string]$ExportCsv,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-PropValue {
    # Akses properti yang aman di bawah StrictMode: properti yang tidak
    # ada (versi Windows/cmdlet beda-beda) menghasilkan $null, bukan error.
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function ConvertTo-IsoString {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    return [string]$Value
}

function Get-SeverityName {
    # SeverityID Microsoft Defender: 1 Low, 2 Moderate, 4 High, 5 Severe.
    param($SeverityId)
    switch ([string]$SeverityId) {
        '1' { return 'Low' }
        '2' { return 'Moderate' }
        '4' { return 'High' }
        '5' { return 'Severe' }
        default { return 'Unknown' }
    }
}

function Get-DefenderStatus {
    param([datetime]$Now = (Get-Date))
    $raw = Get-MpComputerStatus
    $sigUpdated = Get-PropValue $raw 'AntivirusSignatureLastUpdated'
    $sigAgeDays = $null
    if ($sigUpdated -is [datetime]) {
        $sigAgeDays = [math]::Round(($Now - $sigUpdated).TotalDays, 1)
    }
    $warnings = @()
    if (-not (Get-PropValue $raw 'AntivirusEnabled')) {
        $warnings += 'Antivirus TIDAK aktif.'
    }
    if (-not (Get-PropValue $raw 'RealTimeProtectionEnabled')) {
        $warnings += 'Real-time protection TIDAK aktif.'
    }
    if ($null -ne $sigAgeDays -and $sigAgeDays -gt 3) {
        $warnings += "Signature sudah $sigAgeDays hari tidak diperbarui."
    }
    return [pscustomobject][ordered]@{
        AntivirusEnabled              = [bool](Get-PropValue $raw 'AntivirusEnabled')
        RealTimeProtectionEnabled     = [bool](Get-PropValue $raw 'RealTimeProtectionEnabled')
        BehaviorMonitorEnabled        = [bool](Get-PropValue $raw 'BehaviorMonitorEnabled')
        TamperProtectionEnabled       = [bool](Get-PropValue $raw 'IsTamperProtected')
        RunningMode                   = [string](Get-PropValue $raw 'AMRunningMode')
        SignatureVersion              = [string](Get-PropValue $raw 'AntivirusSignatureVersion')
        SignatureLastUpdated          = ConvertTo-IsoString $sigUpdated
        SignatureAgeDays              = $sigAgeDays
        QuickScanStart                = ConvertTo-IsoString (Get-PropValue $raw 'QuickScanStartTime')
        QuickScanEnd                  = ConvertTo-IsoString (Get-PropValue $raw 'QuickScanEndTime')
        FullScanStart                 = ConvertTo-IsoString (Get-PropValue $raw 'FullScanStartTime')
        FullScanEnd                   = ConvertTo-IsoString (Get-PropValue $raw 'FullScanEndTime')
        Warnings                      = @($warnings)
    }
}

function Get-ThreatHistory {
    param(
        [int]$Limit = 10,
        [int]$SinceDays = 0,
        [datetime]$Now = (Get-Date)
    )
    # Peta ThreatID -> nama/severity/aktif dari Get-MpThreat.
    $threatById = @{}
    foreach ($threat in @(Get-MpThreat)) {
        $id = Get-PropValue $threat 'ThreatID'
        if ($null -ne $id) { $threatById[[string]$id] = $threat }
    }

    $entries = @()
    foreach ($detection in @(Get-MpThreatDetection)) {
        $detectedAt = Get-PropValue $detection 'InitialDetectionTime'
        if ($SinceDays -gt 0 -and $detectedAt -is [datetime] -and
            $detectedAt -lt $Now.AddDays(-$SinceDays)) {
            continue
        }
        $threatId = Get-PropValue $detection 'ThreatID'
        $threat = $null
        if ($null -ne $threatId -and $threatById.ContainsKey([string]$threatId)) {
            $threat = $threatById[[string]$threatId]
        }
        $resources = Get-PropValue $detection 'Resources'
        $entries += [pscustomobject][ordered]@{
            DetectedAt     = ConvertTo-IsoString $detectedAt
            ThreatName     = if ($threat) { [string](Get-PropValue $threat 'ThreatName') } else { '(tidak dikenal)' }
            Severity       = if ($threat) { Get-SeverityName (Get-PropValue $threat 'SeverityID') } else { 'Unknown' }
            IsActive       = if ($threat) { [bool](Get-PropValue $threat 'IsActive') } else { $false }
            ActionSuccess  = [bool](Get-PropValue $detection 'ActionSuccess')
            ThreatStatusId = Get-PropValue $detection 'ThreatStatusID'
            ProcessName    = [string](Get-PropValue $detection 'ProcessName')
            Resources      = if ($resources) { (@($resources) -join '; ') } else { '' }
        }
    }
    # Terbaru dulu; DetectedAt format ISO jadi sortir string = sortir waktu.
    $entries = @($entries | Sort-Object DetectedAt -Descending)
    if ($Limit -gt 0 -and $entries.Count -gt $Limit) {
        $entries = @($entries | Select-Object -First $Limit)
    }
    return $entries
}

function Invoke-DefenderScan {
    param(
        [string]$Type,
        [string]$Path,
        [switch]$UpdateFirst
    )
    $started = Get-Date
    if ($UpdateFirst) { Update-MpSignature }
    switch ($Type) {
        'Quick'  { Start-MpScan -ScanType QuickScan }
        'Full'   { Start-MpScan -ScanType FullScan }
        'Custom' { Start-MpScan -ScanType CustomScan -ScanPath $Path }
    }
    $finished = Get-Date
    return [pscustomobject][ordered]@{
        ScanType        = $Type
        ScanPath        = if ($Type -eq 'Custom') { $Path } else { $null }
        SignaturesUpdated = [bool]$UpdateFirst
        StartedAt       = ConvertTo-IsoString $started
        FinishedAt      = ConvertTo-IsoString $finished
        DurationSeconds = [math]::Round(($finished - $started).TotalSeconds, 1)
    }
}

function Invoke-DefenderScanMain {
    # Mengembalikan @{ ExitCode; Result; ErrorMessage } — tidak exit
    # sendiri supaya bisa diuji dari smoke test.
    param(
        [string]$Type = 'Quick',
        [string]$Path,
        [switch]$UpdateFirst,
        [int]$Limit = 10,
        [int]$Since = 0,
        [datetime]$Now = (Get-Date)
    )
    if ($Limit -lt 0) {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = '-ThreatLimit tidak boleh negatif.' }
    }
    if ($Since -lt 0) {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = '-SinceDays tidak boleh negatif.' }
    }
    if ($Type -eq 'Custom' -and -not $Path) {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = '-ScanType Custom butuh -ScanPath.' }
    }
    if ($Type -ne 'Custom' -and $Path) {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = '-ScanPath hanya untuk -ScanType Custom.' }
    }
    if ($Type -eq 'Custom' -and -not (Test-Path -LiteralPath $Path)) {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = "ScanPath tidak ditemukan: $Path" }
    }
    foreach ($cmdlet in 'Get-MpComputerStatus', 'Get-MpThreatDetection', 'Get-MpThreat') {
        if (-not (Get-Command $cmdlet -ErrorAction SilentlyContinue)) {
            return @{ ExitCode = 2; Result = $null
                      ErrorMessage = "Cmdlet $cmdlet tidak tersedia. Script ini butuh Windows dengan Microsoft Defender." }
        }
    }
    if ($Type -ne 'None' -and -not (Get-Command 'Start-MpScan' -ErrorAction SilentlyContinue)) {
        return @{ ExitCode = 2; Result = $null
                  ErrorMessage = 'Cmdlet Start-MpScan tidak tersedia. Script ini butuh Windows dengan Microsoft Defender.' }
    }
    if ($UpdateFirst -and -not (Get-Command 'Update-MpSignature' -ErrorAction SilentlyContinue)) {
        return @{ ExitCode = 2; Result = $null
                  ErrorMessage = 'Cmdlet Update-MpSignature tidak tersedia. Script ini butuh Windows dengan Microsoft Defender.' }
    }

    try {
        $scan = $null
        if ($Type -ne 'None') {
            $scan = Invoke-DefenderScan -Type $Type -Path $Path -UpdateFirst:$UpdateFirst
        }
        $status = Get-DefenderStatus -Now $Now
        $threats = @(Get-ThreatHistory -Limit $Limit -SinceDays $Since -Now $Now)
    } catch {
        return @{ ExitCode = 2; Result = $null; ErrorMessage = "Gagal: $($_.Exception.Message)" }
    }

    $activeCount = @($threats | Where-Object { $_.IsActive }).Count
    $result = [pscustomobject][ordered]@{
        Status  = $status
        Scan    = $scan
        Threats = @($threats)
        Summary = [pscustomobject][ordered]@{
            ThreatsShown   = $threats.Count
            ActiveThreats  = $activeCount
            Warnings       = @($status.Warnings)
        }
    }
    $exitCode = 0
    if ($activeCount -gt 0 -or -not $status.AntivirusEnabled -or
        -not $status.RealTimeProtectionEnabled) {
        $exitCode = 1
    }
    return @{ ExitCode = $exitCode; Result = $result; ErrorMessage = $null }
}

function Show-Result {
    param(
        $Result,
        [switch]$Json,
        [string]$CsvPath,
        [switch]$QuietMode
    )
    if ($CsvPath) {
        @($Result.Threats) | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
        if (-not $QuietMode -and -not $Json) {
            Write-Host "CSV: $CsvPath ($($Result.Threats.Count) baris threat)"
        }
    }
    if ($Json) {
        ConvertTo-Json -InputObject $Result -Depth 5
        return
    }
    $summaryLine = 'Threat ditampilkan: {0}, aktif: {1}.' -f `
        $Result.Summary.ThreatsShown, $Result.Summary.ActiveThreats
    if ($QuietMode) {
        Write-Host $summaryLine
        foreach ($warning in $Result.Summary.Warnings) { Write-Host "PERINGATAN: $warning" }
        return
    }
    $s = $Result.Status
    Write-Host '=== Status Windows Defender ==='
    Write-Host ("Antivirus            : {0}" -f $(if ($s.AntivirusEnabled) { 'aktif' } else { 'TIDAK AKTIF' }))
    Write-Host ("Real-time protection : {0}" -f $(if ($s.RealTimeProtectionEnabled) { 'aktif' } else { 'TIDAK AKTIF' }))
    Write-Host ("Tamper protection    : {0}" -f $(if ($s.TamperProtectionEnabled) { 'aktif' } else { 'tidak aktif/tidak diketahui' }))
    if ($s.RunningMode) { Write-Host "Mode                 : $($s.RunningMode)" }
    Write-Host "Signature            : $($s.SignatureVersion) (update $($s.SignatureLastUpdated))"
    if ($s.QuickScanEnd) { Write-Host "Quick scan terakhir  : $($s.QuickScanEnd)" }
    if ($s.FullScanEnd) { Write-Host "Full scan terakhir   : $($s.FullScanEnd)" }
    foreach ($warning in $s.Warnings) { Write-Host "PERINGATAN: $warning" }
    if ($Result.Scan) {
        Write-Host ''
        Write-Host ("Scan {0} selesai dalam {1} detik ({2} s/d {3})." -f `
            $Result.Scan.ScanType, $Result.Scan.DurationSeconds, `
            $Result.Scan.StartedAt, $Result.Scan.FinishedAt)
    }
    Write-Host ''
    if ($Result.Threats.Count -eq 0) {
        Write-Host 'Tidak ada riwayat deteksi threat.'
    } else {
        Write-Host '=== Riwayat deteksi (terbaru dulu) ==='
        $Result.Threats |
            Select-Object DetectedAt, ThreatName, Severity, IsActive, ActionSuccess, Resources |
            Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    }
    Write-Host $summaryLine
}

# --- main (dilewati saat di-dot-source, misal dari smoke test) ---
if ($MyInvocation.InvocationName -ne '.') {
    $outcome = Invoke-DefenderScanMain -Type $ScanType -Path $ScanPath `
        -UpdateFirst:$UpdateSignatures -Limit $ThreatLimit -Since $SinceDays
    if ($outcome.ErrorMessage) {
        Write-Error $outcome.ErrorMessage -ErrorAction Continue
        exit 2
    }
    Show-Result -Result $outcome.Result -Json:$AsJson -CsvPath $ExportCsv -QuietMode:$Quiet
    exit $outcome.ExitCode
}
