<#
.SYNOPSIS
  CSCAN - Daftarkan cscan_windows_schannel_listener.ps1 sebagai Scheduled Task
  agar TIDAK terikat pada sesi SSH/RDP/konsol yang membukanya, dan bertahan
  lintas reboot VM. Ini menggantikan pola "Start-Job dalam sesi interaktif"
  yang mati saat sesi ditutup.

.PARAMETER LegacyThumbprint / ModernThumbprint / LegacyPort / ModernPort
  Sama seperti parameter cscan_windows_schannel_listener.ps1.
.PARAMETER ScriptPath
  Lokasi cscan_windows_schannel_listener.ps1 di VM (default: direktori sama
  dengan skrip ini).

.CONTOH
  .\cscan_windows_register_listener_task.ps1 `
      -LegacyThumbprint <thumbprint_legacy> `
      -ModernThumbprint <thumbprint_modern>

  Setelah didaftarkan, task langsung dijalankan sekali agar listener aktif
  tanpa perlu reboot. Verifikasi dengan:
    Get-ScheduledTask -TaskName "CSCAN-SchannelListener"
    openssl s_client -connect 192.168.102.237:8444   # dijalankan dari josh1

  Jaringan dhimaz terkonfirmasi bridged/LAN (bukan host-only VirtualBox),
  sehingga listener membatasi koneksi masuk hanya dari IP josh1 (lihat
  parameter -OrchestratorIP, diteruskan ke cscan_windows_schannel_listener.ps1).

.CATATAN
  BELUM DIUJI pada instans Windows 11 nyata. Laporkan error persis bila
  Register-ScheduledTask atau eksekusi task gagal.
#>

param(
    [Parameter(Mandatory=$true)][string]$LegacyThumbprint,
    [Parameter(Mandatory=$true)][string]$ModernThumbprint,
    [int]$LegacyPort = 8444,
    [int]$ModernPort = 8443,
    [string]$OrchestratorIP = "192.168.102.198",
    [string]$ScriptPath = "$PSScriptRoot\cscan_windows_schannel_listener.ps1"
)

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

if (-not (Test-Path $ScriptPath)) {
    throw "cscan_windows_schannel_listener.ps1 tidak ditemukan di $ScriptPath. Set -ScriptPath ke lokasi yang benar."
}

$TaskName = "CSCAN-SchannelListener"

# Hapus task lama bila sudah pernah didaftarkan (idempotent — aman dijalankan ulang)
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

$Action = New-ScheduledTaskAction -Execute "pwsh.exe" -Argument (
    "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" " +
    "-LegacyThumbprint $LegacyThumbprint -ModernThumbprint $ModernThumbprint " +
    "-LegacyPort $LegacyPort -ModernPort $ModernPort -OrchestratorIP $OrchestratorIP"
)

# Trigger "At startup" -> independen dari sesi SSH/RDP/konsol mana pun.
$Trigger = New-ScheduledTaskTrigger -AtStartup

# Jalankan sebagai SYSTEM dengan hak tertinggi -> tidak terkena filter UAC
# remote-token yang membatasi sesi SSH biasa, dan tidak butuh akun tetap login.
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "CSCAN - Listener TLS Schannel (legacy+modern) untuk simpul Windows testbed" | Out-Null

Write-Host "Task '$TaskName' terdaftar (trigger: At startup, run as SYSTEM)." -ForegroundColor Green
Write-Host "Menjalankan sekali sekarang agar listener aktif tanpa perlu reboot ..." -ForegroundColor Yellow
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 2

$info = Get-ScheduledTask -TaskName $TaskName | Get-ScheduledTaskInfo
Write-Host "`nStatus task    : $($info.LastTaskResult) (0 = masih berjalan/OK untuk task yang loop terus)"
Write-Host "Terakhir jalan : $($info.LastRunTime)"
Write-Host "`nVerifikasi listener benar-benar mendengarkan (jalankan di VM Windows):"
Write-Host "  Get-NetTCPConnection -LocalPort $LegacyPort,$ModernPort -State Listen"
Write-Host "`nSesi SSH/RDP sekarang bisa ditutup dengan aman - listener tetap berjalan"
Write-Host "sebagai task SYSTEM, tidak terikat sesi ini."
Write-Host "`nUntuk menghentikan: Stop-ScheduledTask -TaskName '$TaskName'; taskkill /IM pwsh.exe /F  (bila perlu paksa)"
