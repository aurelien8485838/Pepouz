# No installation, publication, signing, or Git mutation.
param([switch]$Network, [switch]$NetworkOnly)
$ErrorActionPreference = 'Stop'
if ($NetworkOnly -and -not $Network) { throw 'NetworkOnly requires explicit -Network consent.' }
$python = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $python) { throw 'Python 3.11+ est requis. Aucune installation automatique.' }
$arguments = @((Join-Path $PSScriptRoot 'validate-j1.py'))
if ($Network) { $arguments += '--network' }
if ($NetworkOnly) { $arguments += '--network-only' }
& $python.Source @arguments
exit $LASTEXITCODE
