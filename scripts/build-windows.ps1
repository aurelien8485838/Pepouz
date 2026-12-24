# Recette experimentale uniquement. Aucun assemblage ou signature Release.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if ($env:BP_KEYSTORE -or $env:BP_STORE_PASSWORD -or $env:BP_KEY_PASSWORD) {
  throw 'Identifiants de signature officielle presents : recette refusee. Utilisez un environnement distinct, sans ces variables.'
}
if (!(Get-Command java.exe -ErrorAction SilentlyContinue)) { throw 'Installez un JDK 17 et configurez JAVA_HOME et PATH.' }
$sdk = $env:ANDROID_HOME
if (!$sdk) { $sdk = $env:ANDROID_SDK_ROOT }
if (!$sdk) { throw 'Configurez ANDROID_HOME ou ANDROID_SDK_ROOT vers le SDK Android 35, meme si local.properties existe.' }
$tools = Join-Path $sdk 'build-tools\35.0.0'
$zipalign = Join-Path $tools 'zipalign.exe'
$apksigner = Join-Path $tools 'apksigner.bat'
foreach ($tool in @($zipalign, $apksigner)) {
  if (!(Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Outil SDK requis absent : $tool" }
}
$python = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$python) { throw 'Python 3.11+ est requis pour verifier le contenu de l APK.' }
& $python.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.11+ est requis.' }
$gradle = Get-Command gradle -ErrorAction SilentlyContinue
if (!$gradle) { throw 'Gradle 8.14.8 est requis ; aucune installation automatique.' }
foreach ($abi in @('arm64-v8a','armeabi-v7a','x86','x86_64')) {
  $lib = "app/src/main/jniLibs/$abi/libpepouz_tcp.so"
  if (!(Test-Path -LiteralPath $lib -PathType Leaf) -or (Get-Item -LiteralPath $lib).Length -eq 0) { throw "Bibliotheque native absente : $lib. Utilisez les quatre ABI verifiees du meme commit." }
}
$gradleVersion = & gradle --version
if ($LASTEXITCODE -ne 0 -or !($gradleVersion -match '^Gradle 8\.14\.8\s*$')) { throw 'Gradle 8.14.8 requis pour cette candidate.' }
$gradleVersion
& gradle --no-daemon --dependency-verification strict --console=plain '-PpepouzExperimental=true' :app:lintDebug :app:assembleDebug
if ($LASTEXITCODE -ne 0) { throw 'Compilation ou Lint echoue.' }
$apk = 'app/build/outputs/apk/debug/app-debug.apk'
if (!(Test-Path -LiteralPath $apk -PathType Leaf)) { throw 'APK de recette absent.' }
$size = (Get-Item -LiteralPath $apk).Length
if ($size -le 0 -or $size -ge 5242880) { throw 'Taille APK invalide : plafond strict de 5 Mio.' }
& $python.Source scripts/check-tcp-apk.py $apk
if ($LASTEXITCODE -ne 0) { throw 'Controle du contenu APK echoue.' }
& $zipalign -c -P 16 -v 4 $apk
if ($LASTEXITCODE -ne 0) { throw 'Alignement APK echoue.' }
& $apksigner verify --verbose --print-certs $apk
if ($LASTEXITCODE -ne 0) { throw 'Verification de la signature APK echouee.' }
$hash = Get-FileHash -LiteralPath $apk -Algorithm SHA256
Write-Host "APK de recette : $apk ($size octets)"
Write-Host "SHA-256 : $($hash.Hash)"
Write-Host 'Ne pas diffuser comme version officielle. Provenance des ABI et recette physique a verifier separement.'
