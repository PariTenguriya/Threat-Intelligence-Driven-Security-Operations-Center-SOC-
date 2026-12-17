<#
  VIGIL-SOC lab check. READ-ONLY: it only reads host info and tries TCP connections.
  It changes nothing, logs in nowhere, and needs no passwords.

  Run on the home Dell (VMs powered on):
      powershell -ExecutionPolicy Bypass -File scripts\lab_check.ps1

  Edit the IPs below if your real addresses differ (the documented ones are NOT confirmed).
#>
$targets = @(
  @{ Name='Wazuh manager';   Ip='192.168.56.5';  Ports=@(443, 9200, 55000, 1514) },
  @{ Name='MISP';            Ip='192.168.56.6';  Ports=@(443, 22) },
  @{ Name='Windows victim';  Ip='192.168.56.10'; Ports=@() },
  @{ Name='Kali attacker';   Ip='192.168.56.20'; Ports=@() }
)

function Test-Port($ip, $port, $ms = 1500) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $r = $c.BeginConnect($ip, $port, $null, $null)
    return ($r.AsyncWaitHandle.WaitOne($ms) -and $c.Connected)
  } catch { return $false } finally { $c.Close() }
}

Write-Host "=== Host ===" -ForegroundColor Cyan
$m = Get-CimInstance Win32_ComputerSystem
"{0}  |  RAM {1} GB" -f $m.Model, [math]::Round($m.TotalPhysicalMemory/1GB,1)
Get-CimInstance Win32_VideoController | ForEach-Object { "GPU: {0}" -f $_.Name }
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
  nvidia-smi --query-gpu=name,memory.total --format=csv,noheader
} else { "nvidia-smi: not found" }
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Free } |
  ForEach-Object { "Drive {0}: free {1} GB" -f $_.Name, [math]::Round($_.Free/1GB) }

Write-Host "`n=== VMware ===" -ForegroundColor Cyan
$vmrun = Get-ChildItem 'C:\Program Files (x86)\VMware','C:\Program Files\VMware','D:\CyberSecurity\VM Ware' `
  -Filter vmrun.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($vmrun) { & $vmrun.FullName list } else { "vmrun.exe not found; check VMware manually" }

Write-Host "`n=== Host-only network ===" -ForegroundColor Cyan
$ho = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.56.*' }
if ($ho) { $ho | ForEach-Object { "{0}: {1}" -f $_.InterfaceAlias, $_.IPAddress } }
else { "No 192.168.56.x adapter on this host. VMnet host-only is missing or uses another subnet." }

Write-Host "`n=== Lab reachability ===" -ForegroundColor Cyan
foreach ($t in $targets) {
  $ping = Test-Connection -ComputerName $t.Ip -Count 1 -Quiet -ErrorAction SilentlyContinue
  $ports = ($t.Ports | ForEach-Object { "{0}:{1}" -f $_, $(if (Test-Port $t.Ip $_) {'open'} else {'closed/filtered'}) }) -join '  '
  "{0,-16} {1,-14} ping={2,-5} {3}" -f $t.Name, $t.Ip, $ping, $ports
}

Write-Host "`n=== Ollama ===" -ForegroundColor Cyan
try {
  $r = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3
  "Ollama reachable. Models: " + (($r.models | ForEach-Object { $_.name }) -join ', ')
} catch { "Ollama not reachable on 127.0.0.1:11434" }

Write-Host "`nNote: ping can be blocked even when a VM is fine. An open port is stronger evidence." -ForegroundColor DarkGray
