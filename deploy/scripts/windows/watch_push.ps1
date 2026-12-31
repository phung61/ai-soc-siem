# Endpoint Windows: theo doi thu muc, day file moi sang share incoming/files cua ai-1
$src = "C:\malware_watch"
$dst = "\\192.168.10.20\malware_in"
New-Item -ItemType Directory -Force -Path $src | Out-Null
net use $dst /user:adminal <MAT_KHAU_SMB> 2>$null
$seen = @{}
Write-Host "Theo doi $src -> $dst"
while ($true) {
  Get-ChildItem -Path $src -File | ForEach-Object {
    if (-not $seen.ContainsKey($_.Name)) {
      Start-Sleep -Milliseconds 800
      Copy-Item $_.FullName -Destination $dst -Force
      Write-Host "Da day: $($_.Name)"
      $seen[$_.Name] = $true
    }
  }
  Start-Sleep -Seconds 3
}
