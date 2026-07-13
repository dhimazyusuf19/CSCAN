# ============================================================
# CSCAN Windows Mixed Test Bed Generator - v2 (gabungan)
# Perubahan dari draf sebelumnya:
#   - id_rsa/id_rsa.pub DIPINDAH ke subfolder ssh\ (bug lokasi diperbaiki -
#     lihat penjelasan HIGH_PROB_DIR_NAMES di ep_scanner_FIXED.py)
#   - secret.key SENGAJA DIBIARKAN format AES-teks -- ini bukan bug, tapi
#     kasus uji yang mengekspos gap struktural: parse_private_key() tidak
#     punya jalur klasifikasi kunci simetris sama sekali. Diharapkan
#     PARSE_FAIL, dan itu valid sebagai temuan BAB V/VI, bukan galat.
#   - Ditambahkan sshd_config (nama dikenali CONFIG_FILENAMES) supaya ada
#     kasus positif yang menguji parse_crypto_config() sungguhan
#   - ground_truth.json DIHAPUS dari skrip ini -- ground truth sekarang
#     memakai skema MANIFEST.csv proyek (baris terpisah, lihat
#     ep_manifest_cscan_test_additions.csv)
# ============================================================

$ErrorActionPreference = "Stop"

$TestDir = "C:\CSCAN-Test"
$SshDir  = Join-Path $TestDir "ssh"
$PfxPasswordPlain = "CSCAN-Test-2026!"
$PfxPassword = ConvertTo-SecureString -String $PfxPasswordPlain -AsPlainText -Force

Write-Host "========================================="
Write-Host " CSCAN Windows Mixed Test Bed Generator v2"
Write-Host "========================================="

# ------------------------------------------------------------
# 1. Buat ulang direktori test bed (idempotent)
# ------------------------------------------------------------
if (Test-Path $TestDir) {
    Write-Host "[INFO] Membersihkan isi test bed lama..."
    Get-ChildItem -Path $TestDir -Force | Remove-Item -Recurse -Force -ErrorAction Stop
}
New-Item -ItemType Directory -Path $TestDir -Force | Out-Null
New-Item -ItemType Directory -Path $SshDir -Force | Out-Null
Write-Host "[OK] Direktori siap: $TestDir (+ subfolder ssh\)"

# ------------------------------------------------------------
# 2. Sertifikat self-signed RSA 2048
# ------------------------------------------------------------
Write-Host "[INFO] Membuat sertifikat RSA 2048..."
$Certificate = New-SelfSignedCertificate `
    -Subject "CN=CSCAN-Windows-Mixed" `
    -FriendlyName "CSCAN Windows Mixed Test Certificate" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -NotAfter (Get-Date).AddYears(2) `
    -KeyUsage DigitalSignature, KeyEncipherment
Write-Host "[OK] Sertifikat dibuat. Thumbprint: $($Certificate.Thumbprint)"

# ------------------------------------------------------------
# 3. server.cer / server.der (DER)
# ------------------------------------------------------------
$CerPath = Join-Path $TestDir "server.cer"
Export-Certificate -Cert $Certificate -FilePath $CerPath -Type CERT | Out-Null
Copy-Item -Path $CerPath -Destination (Join-Path $TestDir "server.der") -Force
Write-Host "[OK] server.cer dan server.der dibuat (DER)."

# ------------------------------------------------------------
# 4. server.pfx + backup.p12 (SELALU berpassword -> ENCRYPTED di scanner,
#    ini batasan Export-PfxCertificate, bukan bug skrip)
# ------------------------------------------------------------
$PfxPath = Join-Path $TestDir "server.pfx"
Export-PfxCertificate -Cert $Certificate -FilePath $PfxPath -Password $PfxPassword `
    -CryptoAlgorithmOption AES256_SHA256 | Out-Null
Copy-Item -Path $PfxPath -Destination (Join-Path $TestDir "backup.p12") -Force
Write-Host "[OK] server.pfx dan backup.p12 dibuat (berpassword -> keduanya diharapkan ENCRYPTED)."

# ------------------------------------------------------------
# 5. cert.pem + server.crt (PEM, ekstraksi defensif)
# ------------------------------------------------------------
$PemTempPath = Join-Path $TestDir "certificate-temp.pem"
$PemPath = Join-Path $TestDir "cert.pem"
$CrtPath = Join-Path $TestDir "server.crt"

certutil.exe -encode $CerPath $PemTempPath | Out-Null
$PemContent = Get-Content $PemTempPath
$BeginIndex = [Array]::IndexOf($PemContent, "-----BEGIN CERTIFICATE-----")
$EndIndex   = [Array]::IndexOf($PemContent, "-----END CERTIFICATE-----")

if ($BeginIndex -ge 0 -and $EndIndex -ge $BeginIndex) {
    $CleanPem = $PemContent[$BeginIndex..$EndIndex]
    Set-Content -Path $PemPath -Value $CleanPem -Encoding ASCII
    Set-Content -Path $CrtPath -Value $CleanPem -Encoding ASCII
} else {
    throw "Gagal mengonversi sertifikat ke format PEM."
}
Remove-Item $PemTempPath -Force
Write-Host "[OK] cert.pem dan server.crt dibuat (PEM)."

# ------------------------------------------------------------
# 6. id_rsa / id_rsa.pub -- DIPINDAH ke ssh\ (perbaikan dari draf sebelumnya)
# ------------------------------------------------------------
$SshKeyPath = Join-Path $SshDir "id_rsa"
$SshKeygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue

if ($null -ne $SshKeygen) {
    Write-Host "[INFO] Membuat SSH RSA key pair di ssh\..."
    & ssh-keygen.exe -t rsa -b 2048 -f $SshKeyPath -N '""' -C "cscan-windows-mixed" -q
    if ((Test-Path $SshKeyPath) -and (Test-Path "$SshKeyPath.pub")) {
        Write-Host "[OK] ssh\id_rsa dan ssh\id_rsa.pub dibuat -- LOKASI SUDAH BENAR utk terdeteksi ep_scanner."
    } else {
        throw "ssh-keygen berjalan tetapi file SSH key tidak ditemukan."
    }
} else {
    Write-Warning "ssh-keygen tidak ditemukan. Aktifkan: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
    Write-Warning "TIDAK membuat fallback dummy -- isi palsu akan PARSE_FAIL dan tidak menguji apa pun yang berarti."
}

# ------------------------------------------------------------
# 7. secret.key -- SENGAJA DIBIARKAN (lihat catatan header skrip)
# ------------------------------------------------------------
Write-Host "[INFO] Membuat secret.key (format AES-teks, DIHARAPKAN PARSE_FAIL -- lihat catatan)..."
$RandomKey = New-Object byte[] 32
$RandomGenerator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $RandomGenerator.GetBytes($RandomKey) } finally { $RandomGenerator.Dispose() }
$Base64Key = [Convert]::ToBase64String($RandomKey)

@"
# CSCAN symmetric key test asset
# CATATAN: file ini SENGAJA dalam format yang tidak bisa diparse
# parse_private_key() di ep_scanner_FIXED.py -- parser itu cuma punya
# loader utk kunci ASIMETRIS (RSA/EC/DSA/Ed25519). Ini kasus uji utk
# mengekspos gap struktural modul EP thd kunci simetris, bukan kesalahan.
algorithm=AES-256
encoding=Base64
key=$Base64Key
"@ | Set-Content -Path (Join-Path $TestDir "secret.key") -Encoding ASCII
Write-Host "[OK] secret.key dibuat."

# ------------------------------------------------------------
# 8. config.json (TETAP dibuat, TIDAK akan terdeteksi ep_scanner)
# ------------------------------------------------------------
$Config = [ordered]@{
    application = "CSCAN Windows Mixed Test Application"
    environment = "test"
    tls = [ordered]@{
        enabled = $true; minimum_version = "TLS1.2"; preferred_version = "TLS1.3"
        certificate = "cert.pem"; private_key_container = "server.pfx"
        cipher_suites = @("TLS_AES_256_GCM_SHA384","TLS_AES_128_GCM_SHA256","TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
    }
    cryptography = [ordered]@{
        asymmetric = @([ordered]@{ algorithm = "RSA"; key_size = 2048; status = "quantum-vulnerable" })
        symmetric  = @([ordered]@{ algorithm = "AES"; key_size = 256; mode = "GCM"; status = "recommended" })
        hashes = @(
            [ordered]@{ algorithm = "SHA-256"; status = "recommended" }
            [ordered]@{ algorithm = "SHA-1"; status = "legacy" }
            [ordered]@{ algorithm = "MD5"; status = "deprecated" }
        )
    }
}
# CATATAN: pfx_password SENGAJA DIHAPUS dari sini (praktik buruk menaruh
# password asli di berkas config contoh, meski file ini toh tak terjangkau
# scanner -- tetap dihindari sbg kebiasaan yang baik).
$Config | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $TestDir "config.json") -Encoding UTF8
Write-Host "[OK] config.json dibuat (TIDAK akan terdeteksi ep_scanner -- ekstensi .json di luar cakupan)."

# ------------------------------------------------------------
# 9. crypto.conf (TETAP dibuat, TIDAK akan terdeteksi ep_scanner)
# ------------------------------------------------------------
@"
# ============================================================
# CSCAN Windows Mixed Cryptographic Configuration
# ============================================================
ENVIRONMENT=test
HOST_PROFILE=windows-mixed
TLS_ENABLED=true
TLS_MIN_VERSION=TLS1.2
TLS_PREFERRED_VERSION=TLS1.3
PUBLIC_KEY_ALGORITHM=RSA
RSA_KEY_SIZE=2048
SIGNATURE_HASH=SHA256
SYMMETRIC_ALGORITHM=AES
SYMMETRIC_KEY_SIZE=256
SYMMETRIC_MODE=GCM
LEGACY_HASH_1=SHA1
LEGACY_HASH_2=MD5
LEGACY_CIPHER=3DES
DEPRECATED_CIPHER=RC4
PQC_MIGRATION_STATUS=PLANNING_REQUIRED
PQC_TARGET_KEM=ML-KEM-768
PQC_TARGET_SIGNATURE=ML-DSA-65
"@ | Set-Content -Path (Join-Path $TestDir "crypto.conf") -Encoding ASCII
Write-Host "[OK] crypto.conf dibuat (TIDAK akan terdeteksi ep_scanner -- sama seperti config.json)."

# ------------------------------------------------------------
# 10. sshd_config -- TAMBAHAN, INI yang benar-benar menguji parse_crypto_config()
# ------------------------------------------------------------
@"
# CSCAN testbed - sshd_config campuran (lemah + kuat)
Ciphers 3des-cbc,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-md5,hmac-sha2-256,hmac-sha2-512
KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256,sntrup761x25519-sha512@openssh.com
HostKeyAlgorithms ssh-rsa,rsa-sha2-256,ssh-ed25519
"@ | Set-Content -Path (Join-Path $TestDir "sshd_config") -Encoding ASCII
Write-Host "[OK] sshd_config dibuat (TAMBAHAN -- nama ini dikenali CONFIG_FILENAMES, akan menghasilkan finding sungguhan)."

# ------------------------------------------------------------
# 11. Ringkasan (TANPA ground_truth.json -- lihat catatan header)
# ------------------------------------------------------------
Write-Host ""
Write-Host "========================================="
Write-Host " TEST BED v2 BERHASIL DIBUAT"
Write-Host "========================================="
Write-Host "Lokasi       : $TestDir"
Write-Host "PFX Password : $PfxPasswordPlain  (dokumentasikan terpisah, JANGAN di config file)"
Write-Host "Certificate  : Cert:\CurrentUser\My\$($Certificate.Thumbprint)"
Write-Host ""
Write-Host "Ground truth: pakai ep_manifest_cscan_test_additions.csv (skema MANIFEST.csv proyek),"
Write-Host "BUKAN ground_truth.json -- supaya kompatibel dgn score_against_manifest.py"
Write-Host ""
Get-ChildItem -Recurse $TestDir | Select-Object @{N='File';E={$_.FullName.Replace($TestDir,'')}}, Length | Format-Table -AutoSize
