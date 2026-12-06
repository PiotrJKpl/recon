$logdir = "C:\Users\PiotrK\AppData\Local\Temp\NetworkRecon_20260410_192026"
$timeout = (Get-Date).AddMinutes(60)
Write-Host "SCAN_MONITOR: started at $(Get-Date). timeout at $timeout"
while ($true) {
    $procs = Get-Process -Name nmap -ErrorAction SilentlyContinue
    if (-not $procs) {
        Write-Host "SCAN_MONITOR: no nmap processes found. Scans complete at $(Get-Date)" -ForegroundColor Green
        break
    }
    $ids = ($procs | ForEach-Object { $_.Id }) -join ','
    Write-Host "SCAN_MONITOR: nmap running PIDs: $ids" -ForegroundColor Yellow
    if ((Get-Date) -gt $timeout) {
        Write-Host "SCAN_MONITOR: timeout reached at $(Get-Date)" -ForegroundColor Red
        break
    }
    Start-Sleep -Seconds 15
}
"Scans completed at $(Get-Date)" | Out-File -FilePath "$logdir\scan_monitor_complete.txt" -Force
Write-Host "SCAN_MONITOR: writing directory summary to console"
Get-ChildItem $logdir | Select-Object Name,Length,LastWriteTime | Format-Table -AutoSize
Write-Host "SCAN_MONITOR: done."