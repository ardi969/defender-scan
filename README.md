# defender-scan

Jalankan scan **Windows Defender** dari CLI, lalu lihat status +
riwayat threat dalam satu ringkasan yang enak dibaca — tanpa buka
Windows Security dan klik-klik menu.

Script PowerShell ini membungkus cmdlet Defender bawaan Windows
(modul `Defender`):

- `Start-MpScan` — Quick / Full / Custom scan
- `Update-MpSignature` — update definisi sebelum scan (opsional)
- `Get-MpComputerStatus` — antivirus & real-time protection aktif
  atau tidak, tamper protection, versi + umur signature, scan
  terakhir
- `Get-MpThreatDetection` + `Get-MpThreat` — riwayat deteksi dengan
  nama + severity threat (digabung berdasarkan `ThreatID`)

Peringatan ditampilkan kalau antivirus atau real-time protection
mati, atau signature sudah lebih dari 3 hari tidak diperbarui.

Script ini **tidak menghapus/mengarantina apa pun sendiri** —
tindakan terhadap threat tetap keputusan Defender sesuai
pengaturannya.

## Cara pakai

Butuh Windows 10/11 dengan Microsoft Defender. PowerShell biasa
cukup (scan mungkin minta elevasi tergantung kebijakan mesin).

```powershell
# Quick Scan (default), lalu status + 10 deteksi terakhir
.\defender-scan.ps1

# Tanpa scan — cek status + riwayat saja
.\defender-scan.ps1 -ScanType None

# Update definisi dulu, lalu scan folder Downloads
.\defender-scan.ps1 -ScanType Custom -ScanPath C:\Users\Hamdan\Downloads -UpdateSignatures

# Full scan (bisa lama)
.\defender-scan.ps1 -ScanType Full

# Deteksi 30 hari terakhir sebagai JSON, buat diolah script lain
.\defender-scan.ps1 -ScanType None -SinceDays 30 -AsJson

# Simpan riwayat threat ke CSV
.\defender-scan.ps1 -ScanType None -ThreatLimit 0 -ExportCsv threats.csv
```

Kalau PowerShell menolak menjalankan script, izinkan untuk sesi ini
saja:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Opsi

| Opsi | Keterangan |
| --- | --- |
| `-ScanType Quick\|Full\|Custom\|None` | Jenis scan (default `Quick`; `None` = status + riwayat saja) |
| `-ScanPath <path>` | Folder/file untuk scan `Custom` (wajib di mode itu) |
| `-UpdateSignatures` | Update definisi Defender sebelum scan |
| `-ThreatLimit <n>` | Deteksi terakhir yang ditampilkan (default 10, `0` = semua) |
| `-SinceDays <n>` | Hanya deteksi dalam N hari terakhir (default `0` = semua) |
| `-AsJson` | Output JSON (status + scan + threat + ringkasan) |
| `-ExportCsv <file>` | Simpan daftar threat ke CSV |
| `-Quiet` | Hanya ringkasan satu baris + peringatan |

Contoh output:

```
=== Status Windows Defender ===
Antivirus            : aktif
Real-time protection : aktif
Tamper protection    : aktif
Mode                 : Normal
Signature            : 1.423.123.0 (update 2026-12-12 06:00:00)
Quick scan terakhir  : 2026-12-12 09:04:00

=== Riwayat deteksi (terbaru dulu) ===
DetectedAt          ThreatName            Severity IsActive ActionSuccess Resources
----------          ----------            -------- -------- ------------- ---------
2026-12-11 21:30:00 Trojan:Win32/Contoh.A Severe      False          True file:_C:\Temp\jahat.exe

Threat ditampilkan: 1, aktif: 0.
```

## Exit code

| Code | Arti |
| --- | --- |
| 0 | OK — tidak ada threat aktif, antivirus + real-time protection menyala |
| 1 | Ada threat aktif, atau antivirus/real-time protection mati |
| 2 | Error — salah pakai, cmdlet Defender tidak tersedia, scan gagal |

Exit code 1 membuatnya enak dijadwalkan lewat Task Scheduler buat
cek berkala: `-ScanType None -Quiet`, lalu periksa code-nya.

## Catatan

- `Start-MpScan` menunggu sampai scan selesai; Quick Scan biasanya
  beberapa menit, Full Scan bisa jauh lebih lama.
- Severity mengikuti `SeverityID` Defender: 1 Low, 2 Moderate,
  4 High, 5 Severe; nilai lain ditampilkan `Unknown`.
- `ThreatStatusId` ditampilkan apa adanya (angka dari Defender)
  di JSON/CSV.
- **Belum diuji di Windows asli.** Logika, penggabungan riwayat,
  JSON/CSV, dan exit code diuji di PowerShell 7.4.6 di Linux dengan
  cmdlet Defender yang dimock (`tests/smoke.ps1`, 47 asersi);
  perilaku scan sungguhan mengikuti cmdlet resmi Microsoft.

## Test

```powershell
pwsh -File tests/smoke.ps1
```

## Lisensi

MIT — lihat [LICENSE](LICENSE).
