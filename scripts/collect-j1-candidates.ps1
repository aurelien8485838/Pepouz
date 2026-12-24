# Read-only external acquisition. No Git, publication, keys, or installation.
param([string]$Destination = (Join-Path $HOME ('Downloads\Pepouz-J1-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))))
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Destination) { throw 'Destination already exists' }
New-Item -ItemType Directory -Path $Destination | Out-Null
$sources = [ordered]@{
 'cert-polska-domains.txt' = 'https://hole.cert.pl/domains/v2/domains.txt'
 'hagezi-light-adblock.txt' = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt'
 'hagezi-license.txt' = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/LICENSE'
 'public-suffix-list.dat' = 'https://publicsuffix.org/list/public_suffix_list.dat'
}
$results = foreach ($entry in $sources.GetEnumerator()) {
 $file = Join-Path $Destination $entry.Key
 try {
  # curl.exe is included on modern Windows; never execute downloaded content.
  & curl.exe --fail --silent --show-error --location --max-redirs 3 --proto '=https' --proto-redir '=https' --max-time 120 --max-filesize 16777216 --output ($file + '.part') $entry.Value
  if ($LASTEXITCODE -ne 0) { throw "curl exit $LASTEXITCODE" }
  $size = (Get-Item -LiteralPath ($file + '.part')).Length
  if ($size -le 0 -or $size -gt 16777216) { throw 'Invalid size' }
  Move-Item -LiteralPath ($file + '.part') -Destination $file
  [pscustomobject]@{name=$entry.Key;url=$entry.Value;utc=[DateTime]::UtcNow.ToString('o');bytes=$size;sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant();status='candidate_only'}
 } catch {
  Remove-Item -LiteralPath ($file + '.part') -ErrorAction SilentlyContinue
  [pscustomobject]@{name=$entry.Key;url=$entry.Value;utc=[DateTime]::UtcNow.ToString('o');status='failed';error=$_.Exception.Message}
 }
}
$results | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $Destination 'acquisition.json') -Encoding UTF8
$results | Format-Table name,status,bytes
Write-Host "Candidates only, no approval: $Destination"
if (@($results | Where-Object {$_.status -eq 'failed'}).Count -gt 0) { exit 1 }
