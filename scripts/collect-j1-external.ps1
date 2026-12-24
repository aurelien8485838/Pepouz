# Read-only external acquisition. No Git, publication, keys, or installation.
param([string]$Destination = (Join-Path $HOME ('Downloads\Pepouz-J1-external-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))), [switch]$ProbeDnsProviders)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Destination) { throw 'Destination already exists' }
New-Item -ItemType Directory -Path $Destination | Out-Null
$sources = [ordered]@{
 'adaway-hosts.txt' = 'https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt'
 'adguard-dns-adblock.txt' = 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt'
 'adguard-dns-configuration.json' = 'https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/configuration.json'
 'adguard-dns-license.txt' = 'https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/LICENSE'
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
# Optional explicit consent: test fixed public DNS names only; no browsing history.
$probeStatus = [ordered]@{ status = 'not_requested' }
if ($ProbeDnsProviders) {
 $jar = Join-Path $PSScriptRoot 'j1-dns-probe.jar'
 $java = Get-Command java.exe -ErrorAction SilentlyContinue
 if (-not $java -or -not (Test-Path -LiteralPath $jar)) {
  $probeStatus.status = 'java_or_probe_missing'
 } else {
  $probeStatus.status = 'executed'
  # Preserve error output and exit code; a nonzero result is not a successful qualification.
  $previousError = $ErrorActionPreference
  try {
   $ErrorActionPreference = 'Continue'
   & $java.Source -jar $jar --consent-public-tests 2>&1 | Out-File -LiteralPath (Join-Path $Destination 'h4-probe.tsv') -Encoding utf8
   $probeStatus.exit = $LASTEXITCODE
  } finally { $ErrorActionPreference = $previousError }
 }
}
$probeStatus | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Destination 'h4-status.json') -Encoding UTF8
$zip = $Destination + '.zip'
if (Test-Path -LiteralPath $zip) { throw 'ZIP already exists' }
Compress-Archive -LiteralPath $Destination -DestinationPath $zip
Write-Host "Candidates only, no approval: $zip"
if (@($results | Where-Object {$_.status -eq 'failed'}).Count -gt 0) { exit 1 }
