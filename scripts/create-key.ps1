$ErrorActionPreference='Stop'
$path=Join-Path $HOME 'Pepouz-release.jks'
if(Test-Path $path){throw 'Une clé existe déjà. Ne pas la remplacer.'}
& keytool -genkeypair -keystore $path -alias pepouz -keyalg RSA -keysize 3072 -validity 10000 -dname 'CN=Pepouz' -storetype PKCS12
if($LASTEXITCODE -ne 0){throw 'Création échouée'}
Write-Host "Clé privée : $path. Sauvegardez-la hors ligne. Ne jamais la publier."
