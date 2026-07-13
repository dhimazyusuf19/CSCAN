<#
.SYNOPSIS
  CSCAN - Provisioning aset kriptografi untuk simpul Windows 11 (192.168.56.114)
  Sesuai Tabel 4.10 (BAB IV): simpul "campuran" - SHA-1 legacy + SHA-256, PFX.

.CATATAN METODOLOGIS - BACA SEBELUM MENJALANKAN
  Skrip ini MENEMPATKAN sertifikat sebagai berkas (.cer/.pfx) di direktori
  yang dipindai ep_scanner.py, BUKAN melakukan enumerasi Windows
  Certificate Store (Cert:\LocalMachine\My) via CryptoAPI/CNG.

  Alasan: ep_scanner_FIXED.py saat ini memindai sistem berkas berbasis
  ekstensi (TARGET_EXTENSIONS: .pfx/.cer/.crt/.der/dst.), dan TIDAK
  memiliki logic untuk mengenumerasi cert store Windows secara native.
  Menambahkan enumerasi cert store adalah PENAMBAHAN CAKUPAN modul EP yang
  belum ada di kode - berpotensi di luar jadwal satu semester bila belum
  direncanakan sejak awal.

  [PERLU KEPUTUSAN] Jika Tabel 4.9/4.10 tetap ingin menyebut "cert store",
  redaksi kalimat BAB IV perlu disesuaikan agar konsisten dengan kemampuan
  aktual sistem: sertifikat DIINSTAL ke LocalMachine\My (agar skenario
  realistis - meniru cert store Windows sungguhan) DAN diekspor sebagai
  berkas ke direktori yang dipindai ep_scanner (agar terjangkau scanner
  yang ada). Skrip ini melakukan keduanya. Nyatakan pilihan ini secara
  eksplisit di BAB IV sebagai batasan implementasi, bukan disembunyikan.

  Jalankan skrip ini di Windows 11 (192.168.56.114) sebagai Administrator.
#>

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

# ------------------------------------------------------------------
# 0. Direktori kerja (selaraskan dengan ep_config.json / sc_config.json)
# ------------------------------------------------------------------
$AssetDir  = "C:\cscan\assets"
$CorpusDir = "C:\cscan\corpus"
$LogDir    = "C:\ProgramData\cscan\logs"
New-Item -ItemType Directory -Force -Path $AssetDir  | Out-Null
New-Item -ItemType Directory -Force -Path $CorpusDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir    | Out-Null

# Password PFX - dokumentasikan di lampiran metodologi (BAB V), JANGAN
# commit ke repository publik bila naskah/kode diunggah ke GitHub.
$PfxPasswordPlain = "CscanTestbed2026!"
$PfxPassword = ConvertTo-SecureString -String $PfxPasswordPlain -Force -AsPlainText

# ------------------------------------------------------------------
# 1. Sertifikat LEGACY: RSA-1024, SHA-1 (target: ST=DEP, QR=QV, SEV=C/H)
# ------------------------------------------------------------------
Write-Host "=== [1/4] Sertifikat LEGACY: RSA-1024, SHA-1 ===" -ForegroundColor Yellow
try {
    $legacyCert = New-SelfSignedCertificate `
        -Subject "CN=cscan-legacy.testbed.local,O=CSCAN Testbed,C=ID" `
        -CertStoreLocation "Cert:\LocalMachine\My" `
        -Provider "Microsoft RSA SChannel Cryptographic Provider" `
        -KeyLength 1024 `
        -HashAlgorithm SHA1 `
        -KeyExportPolicy Exportable `
        -KeySpec KeyExchange `
        -NotAfter (Get-Date).AddYears(2) `
        -FriendlyName "CSCAN-Legacy-SHA1-RSA1024"
    Write-Host "  Berhasil. Thumbprint: $($legacyCert.Thumbprint)" -ForegroundColor Green
} catch {
    Write-Host "  GAGAL membuat sertifikat legacy: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  Kemungkinan penyebab: Group Policy 'Minimum RSA key size' aktif," -ForegroundColor Red
    Write-Host "  atau Legacy CSP tidak tersedia pada build Windows ini." -ForegroundColor Red
    Write-Host "  [PERLU VERIFIKASI] Jika gagal, laporkan pesan error persis di atas -" -ForegroundColor Red
    Write-Host "  jangan diam-diam turunkan ke RSA-2048 tanpa mencatat penyimpangan dari Tabel 4.10." -ForegroundColor Red
    throw
}

# ------------------------------------------------------------------
# 2. Sertifikat MODERN: RSA-2048, SHA-256 (target: ST=ACC, QR=QV, SEV=M)
# ------------------------------------------------------------------
Write-Host "`n=== [2/4] Sertifikat MODERN: RSA-2048, SHA-256 ===" -ForegroundColor Yellow
$modernCert = New-SelfSignedCertificate `
    -Subject "CN=cscan-modern.testbed.local,O=CSCAN Testbed,C=ID" `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -KeySpec KeyExchange `
    -NotAfter (Get-Date).AddYears(2) `
    -FriendlyName "CSCAN-Modern-SHA256-RSA2048"
Write-Host "  Berhasil. Thumbprint: $($modernCert.Thumbprint)" -ForegroundColor Green

# ------------------------------------------------------------------
# 3. Ekspor ke berkas agar terjangkau ep_scanner.py (pemindaian berbasis ekstensi)
# ------------------------------------------------------------------
Write-Host "`n=== [3/4] Ekspor ke .pfx / .cer di $AssetDir ===" -ForegroundColor Yellow
Export-PfxCertificate -Cert $legacyCert -FilePath "$AssetDir\legacy_rsa1024_sha1.pfx" -Password $PfxPassword | Out-Null
Export-Certificate    -Cert $legacyCert -FilePath "$AssetDir\legacy_rsa1024_sha1.cer" -Type CERT | Out-Null

Export-PfxCertificate -Cert $modernCert -FilePath "$AssetDir\modern_rsa2048_sha256.pfx" -Password $PfxPassword | Out-Null
Export-Certificate    -Cert $modernCert -FilePath "$AssetDir\modern_rsa2048_sha256.cer" -Type CERT | Out-Null
Write-Host "  Berkas tersimpan di $AssetDir" -ForegroundColor Green

# ------------------------------------------------------------------
# 4. Verifikasi properti AKTUAL (Windows dapat diam-diam menaikkan/menolak
#    parameter lemah tergantung kebijakan grup / FIPS mode / build).
#    JANGAN catat MANIFEST.csv berdasarkan asumsi Tabel 4.10 - catat
#    berdasarkan output verifikasi ini.
# ------------------------------------------------------------------
Write-Host "`n=== [4/4] Verifikasi properti aktual sertifikat ===" -ForegroundColor Yellow
Get-ChildItem "$AssetDir\*.cer" | ForEach-Object {
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($_.FullName)
    [PSCustomObject]@{
        File               = $_.Name
        Subject            = $c.Subject
        SignatureAlgorithm = $c.SignatureAlgorithm.FriendlyName
        KeySize            = $c.PublicKey.Key.KeySize
        Thumbprint         = $c.Thumbprint
    }
} | Format-Table -AutoSize

Write-Host "[PENTING] Cocokkan SignatureAlgorithm/KeySize di atas dengan target" -ForegroundColor Cyan
Write-Host "(SHA1/1024-bit legacy, SHA256/2048-bit modern) SEBELUM mencatat entri" -ForegroundColor Cyan
Write-Host "ini di MANIFEST.csv sebagai ground-truth." -ForegroundColor Cyan

Write-Host "`nThumbprint LEGACY : $($legacyCert.Thumbprint)"
Write-Host "Thumbprint MODERN : $($modernCert.Thumbprint)"
Write-Host "`n>> Simpan kedua thumbprint di atas - dibutuhkan oleh"
Write-Host ">> cscan_windows_schannel_listener.ps1"
