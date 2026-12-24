param([string]$UserHome = 'C:\Users\S3743')
$dst = Join-Path $UserHome "AppData\Local\Salp\backup-$(Get-Date -Format yyyyMMdd)"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
$files = @(
  (Join-Path $UserHome 'AppData\Roaming\salp\desktop\autolisten.json'),
  (Join-Path $UserHome 'AppData\Roaming\salp\desktop\desktop-instance.json'),
  (Join-Path $UserHome 'AppData\Local\Salp\health.log'),
  (Join-Path $UserHome 'AppData\Local\Salp\voice-rooms.json'),
  (Join-Path $UserHome 'AppData\Local\Salp\baseline.json')
)
$copied = 0
foreach ($f in $files) { if (Test-Path $f) { Copy-Item $f $dst -Force; $copied++ } }
Get-ChildItem (Join-Path $UserHome 'AppData\Local\Temp') -Filter 'reg-task2*.ps1' -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item $_.FullName $dst -Force; $copied++ }
Get-ChildItem (Join-Path $UserHome 'AppData\Local\Temp') -Filter 'salp-*-health.ps1' -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item $_.FullName $dst -Force; $copied++ }
Get-ChildItem (Join-Path $UserHome 'AppData\Local\Salp') -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -Skip 8 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Write-Output "BACKUP $dst files=$copied"
