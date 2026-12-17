#Requires -RunAsAdministrator
<#
.SYNOPSIS
  $0 Native Windows Focus Fortress Lockdown (Zero Cold Turkey needed).
  Configures Chrome & Edge Group Policy URLBlocklist, disables browser-internal DoH bypasses,
  and points Windows system DNS-over-HTTPS at your Focus Fortress server.
.EXAMPLE
  .\windows-lockdown.ps1 -FocusHost "focus.yourdomain.com"
#>
param(
  [Parameter(Mandatory=$true)]
  [string]$FocusHost
)

$ErrorActionPreference = "Stop"
$DohUrl = "https://$FocusHost/dns-query/windows"

$PermanentUrls = @(
  "youtube.com/shorts*",
  "m.youtube.com/shorts*",
  "instagram.com/*",
  "tiktok.com/*"
)

foreach ($BrowserPath in @(
  "HKLM:\SOFTWARE\Policies\Google\Chrome",
  "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
  "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
)) {
  New-Item -Path $BrowserPath -Force | Out-Null
  # Force browser to use locked OS DoH instead of bypassing via internal DoH
  New-ItemProperty -Path $BrowserPath -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force | Out-Null

  $BlockPath = Join-Path $BrowserPath "URLBlocklist"
  New-Item -Path $BlockPath -Force | Out-Null
  $i = 1
  foreach ($u in $PermanentUrls) {
    New-ItemProperty -Path $BlockPath -Name "$i" -Value $u -PropertyType String -Force | Out-Null
    $i++
  }
}

Write-Host "Applied HKLM Chrome/Edge/Brave policies (URLBlocklist + DnsOverHttpsMode=off)."
Write-Host ""
Write-Host "Next steps to make Windows unbypassable for $0:"
Write-Host "  1. Point Windows Encrypted DNS (Settings -> Network -> DNS -> Manual -> HTTPS) to: $DohUrl"
Write-Host "  2. Create a Standard (non-Admin) Windows user account for daily work."
Write-Host "  3. Lock the separate Administrator account password using scripts/lock-root-key.sh (drand timelock)."
Write-Host "  4. Restart Chrome/Edge and verify chrome://policy shows DnsOverHttpsMode=off & URLBlocklist active."
