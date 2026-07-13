<#
.SYNOPSIS
  CSCAN - Layanan TLS berbasis Schannel (default Windows) untuk simpul dhimaz
  (Windows 11, 192.168.102.237). Analog dengan "openssl s_server" yang dipakai
  di josh2 (Ubuntu usang/legacy) dan josh1 (Ubuntu baru/safe): membuka dua
  listener TLS pada port berbeda, masing-masing terikat pada satu sertifikat
  (legacy/modern), agar tr_scanner_active.py yang dijalankan dari josh1
  (simpul orkestrasi, 192.168.102.198) dapat melakukan probe TLS terhadap
  keduanya.

  Negosiasi TLS ditangani SslStream (.NET) yang berjalan di atas Schannel -
  bukan implementasi TLS kustom - konsisten dengan Tabel 4.10 yang menyebut
  "layanan Schannel default". Tidak ada versi/cipher TLS yang dipaksakan;
  Windows bernegosiasi sesuai kebijakan default OS pada VM tersebut.

  [KETERBATASAN JARINGAN - WAJIB DICATAT DI BAB IV]
  ipconfig pada dhimaz menunjukkan jaringan aktif adalah bridged/LAN
  (192.168.102.0/24, default gateway 192.168.102.1, DNS suffix "lan"),
  BUKAN jaringan host-only VirtualBox yang terisolasi sebagaimana dinyatakan
  di BAB III.3.3. Adapter host-only ada tapi gagal memperoleh alamat (APIPA
  169.254.x.x), sehingga tidak dipakai. Keputusan yang diambil: tetap
  memakai jaringan bridged apa adanya (bukan memperbaiki host-only), dengan
  mitigasi firewall dibatasi hanya menerima koneksi dari IP josh1
  (-OrchestratorIP di bawah), BUKAN dari seluruh jaringan (Any). Ini
  membatasi paparan tapi TIDAK mengembalikan sifat "lingkungan terisolasi";
  nyatakan sebagai batasan implementasi di BAB IV/V, bukan disembunyikan.

.PARAMETER LegacyThumbprint
  Thumbprint sertifikat legacy (dari output cscan_windows_provision.ps1)
.PARAMETER ModernThumbprint
  Thumbprint sertifikat modern
.PARAMETER LegacyPort
  Port listener untuk sertifikat legacy (default 8444)
.PARAMETER ModernPort
  Port listener untuk sertifikat modern (default 8443)
.PARAMETER OrchestratorIP
  IP simpul orkestrasi TR-PY (josh1) yang DIIZINKAN mengakses listener ini.
  Default 192.168.102.198. Karena jaringan bridged (bukan host-only), rule
  firewall dibatasi ke IP ini saja, bukan Any, untuk membatasi paparan ke
  perangkat lain di LAN yang sama.

.CONTOH
  .\cscan_windows_schannel_listener.ps1 `
      -LegacyThumbprint <thumbprint_legacy> `
      -ModernThumbprint <thumbprint_modern>

.CATATAN
  - Jalankan sebagai Administrator (butuh akses store cert LocalMachine dan
    New-NetFirewallRule).
  - Skrip menjalankan dua listener sebagai background PowerShell Job.
    Untuk persist lintas reboot, daftarkan sebagai Scheduled Task pemicu
    "At startup" yang menjalankan skrip ini (di luar cakupan skrip ini -
    lakukan via Task Scheduler GUI atau Register-ScheduledTask).
  - BELUM DIUJI pada instans Windows 11 nyata (dibuat tanpa akses lingkungan
    Windows). Jalankan, laporkan error persis bila ada, lalu skrip akan
    direvisi - ikuti pola kerja upload-and-verify yang sudah berjalan.
#>

param(
    [Parameter(Mandatory=$true)][string]$LegacyThumbprint,
    [Parameter(Mandatory=$true)][string]$ModernThumbprint,
    [int]$LegacyPort = 8444,
    [int]$ModernPort = 8443,
    [string]$OrchestratorIP = "192.168.102.198"
)

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

function Start-CscanTlsListener {
    param([string]$Thumbprint, [int]$Port, [string]$Label)

    $cert = Get-ChildItem "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction Stop
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $Port)
    $listener.Start()
    Write-Output "[$Label] Listening on 0.0.0.0:$Port (cert: $($cert.Subject))"

    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            $stream = $client.GetStream()
            $ssl = New-Object System.Net.Security.SslStream($stream, $false)
            # SslProtocols.None -> serahkan pemilihan versi/cipher ke Schannel
            # dan kebijakan default OS, bukan dipaksa dari skrip ini.
            $ssl.AuthenticateAsServer($cert, $false, [System.Security.Authentication.SslProtocols]::None, $false)
            Write-Output "[$Label] Handshake OK dari $($client.Client.RemoteEndPoint) - Protokol: $($ssl.SslProtocol)"
            Start-Sleep -Milliseconds 200
            $ssl.Close()
        } catch {
            Write-Output "[$Label] Handshake gagal: $($_.Exception.Message)"
        } finally {
            $client.Close()
        }
    }
}

Write-Host "Membuka firewall untuk port $LegacyPort dan $ModernPort, DIBATASI hanya dari $OrchestratorIP (josh1) ..." -ForegroundColor Yellow
Write-Host "(Jaringan dhimaz terkonfirmasi bridged/LAN, bukan host-only -> tidak memakai rule Any)" -ForegroundColor Yellow
Remove-NetFirewallRule -DisplayName "CSCAN-Legacy-TLS" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "CSCAN-Modern-TLS"  -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "CSCAN-Legacy-TLS" -Direction Inbound -Protocol TCP -LocalPort $LegacyPort -RemoteAddress $OrchestratorIP -Action Allow | Out-Null
New-NetFirewallRule -DisplayName "CSCAN-Modern-TLS"  -Direction Inbound -Protocol TCP -LocalPort $ModernPort  -RemoteAddress $OrchestratorIP -Action Allow | Out-Null

# Jalankan dua listener secara paralel sebagai background job agar tidak
# saling blocking (masing-masing while-loop bersifat blocking per koneksi).
$jobLegacy = Start-Job -Name "CscanLegacyTls" -ScriptBlock ${function:Start-CscanTlsListener} -ArgumentList $LegacyThumbprint, $LegacyPort, "LEGACY"
$jobModern = Start-Job -Name "CscanModernTls" -ScriptBlock ${function:Start-CscanTlsListener} -ArgumentList $ModernThumbprint, $ModernPort, "MODERN"

Write-Host "`nKedua listener berjalan sebagai background job:" -ForegroundColor Green
Write-Host "  Receive-Job -Name CscanLegacyTls -Keep   # lihat log listener legacy"
Write-Host "  Receive-Job -Name CscanModernTls -Keep   # lihat log listener modern"
Write-Host "  Get-Job                                   # cek status job"
Write-Host "  Stop-Job CscanLegacyTls,CscanModernTls    # hentikan"

Write-Host "`nUji dari josh1 (192.168.102.198), simpul orkestrasi TR-PY:" -ForegroundColor Cyan
Write-Host "  openssl s_client -connect 192.168.102.237:$LegacyPort"
Write-Host "  openssl s_client -connect 192.168.102.237:$ModernPort"
Write-Host "`nBila openssl s_client GAGAL connect dari perangkat LAIN selain josh1,"
Write-Host "itu tanda rule firewall RemoteAddress bekerja sesuai rencana."
Write-Host "`nBila openssl s_client berhasil menampilkan sertifikat dari josh1, tambahkan"
Write-Host "kedua target ini ke tr_config.json pada josh1 (lihat catatan konfigurasi)."
