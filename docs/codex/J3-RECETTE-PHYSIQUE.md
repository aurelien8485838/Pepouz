# Recette physique locale (expérimentale)

Base CI247, commit 6258d824. Artefact : https://github.com/aurelien8485838/Pepouze/actions/runs/48801902248/artifacts/16529589552

Prérequis : Python 3, OpenSSL, ADB et aapt (Android SDK Build Tools) dans PATH, référence PSL dont SHA256 a été vérifié séparément, smartphone de test autorisé en USB. Ne pas utiliser un appareil dont la connectivité est critique. Extraire l'APK et comparer son SHA256 au fichier CI. Ne pas remplacer une installation existante : désinstaller manuellement uniquement le paquet expérimental si nécessaire (ses données seront perdues).

```powershell
py -3 scripts/install-j3-device-recipe.py --apk "C:\Test\Pepouze-test.apk" --apk-sha256 <SHA256_CI> --psl "C:\Test\public_suffix_list.dat" --psl-sha256 <SHA256_PSL> --output "C:\Test\installation.json" --consent-install-and-network
```

Le corpus est acquis directement depuis AdAway ; clé temporaire détruite, signature valable sept jours, transfert exact dans les fichiers privés du paquet expérimental. Aucune publication, aucune clé officielle, aucun consentement VPN automatisé. Le rapport INSTALLED_NOT_QUALIFIED ne prouve pas l'efficacité. En cas d'échec après installation, le paquet expérimental peut rester installé ; ne pas effacer d'autres applications.

Démarrage explicite : `adb shell am start -n fr.bloquepub.app.experimental/fr.bloquepub.app.VpnRecipeActivity`. Accepter manuellement la boîte de consentement Android. Arrêt : `adb shell am start -a stop -n fr.bloquepub.app.experimental/fr.bloquepub.app.VpnRecipeActivity`. Collecte : script collect-j3-device.py avec le même SHA256. La recette complète nécessite encore des sondes indépendantes et mesures physiques. Aucune admission opérationnelle.

## Parcours unifié Windows/Linux

Utiliser les deux APK issus de la même CI, à partir de CI253 (https://github.com/aurelien8485838/Pepouze/actions/runs/48844697410). Vérifier l'archive et le SHA256 de l'APK principal auprès des preuves CI ; calculer le SHA256 de l'APK de sondes extrait de l'archive authentifiée. Ne pas confondre empreinte mesurée et approbation indépendante.

```powershell
py -3 scripts/run-j3-physical-recipe.py --apk C:\Test\Pepouze-test.apk --apk-sha256 SHA256_APK --probe-apk C:\Test\app-debug-androidTest.apk --probe-sha256 SHA256_PROBE --psl C:\Test\public_suffix_list.dat --psl-sha256 SHA256_PSL --output C:\Test\recette-01 --consent-physical-recipe
```

L'opérateur démarre explicitement le VPN, accepte la boîte Android et confirme READY. Le script ne désinstalle rien et n'efface pas logcat. Trois rapports et un index SHA256 sont produits, y compris un index INCOMPLETE si une étape échoue. Arrêter manuellement le VPN après l'essai. Les sondes fixes et observations ne valent pas qualification représentative ni admission de production.

## Intégrité des deux APK de recette

L'archive CI `Pepouze-test-experimental-dns` contient les deux APK, leurs empreintes SHA256 séparées et le commit de construction. Le fichier `Pepouze-probe.apk.sha256` référence `app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk`. Comparer les deux empreintes après extraction (`Get-FileHash -Algorithm SHA256` sous PowerShell), et vérifier le commit dans `Pepouze-recipe-commit.txt` contre la CI sélectionnée. Ne sélectionner qu'une CI intégralement réussie. Ces APK expérimentaux ne sont ni une distribution officielle ni une preuve de qualification physique.


## Corpus local revu : recette reproductible sans nouvelle acquisition

Le parcours unifié accepte désormais un dossier d'acquisition local, avec les deux empreintes indépendamment revues et la revue effective des droits. Il reconstruit le corpus à partir du snapshot source et refuse toute divergence avant installation. Utiliser les deux APK d'une même CI intégralement réussie ; ce mode ne nécessite pas de recompiler l'APK ni de télécharger de nouveau le corpus.

```powershell
py -3 scripts/run-j3-physical-recipe.py --apk C:\Test\Pepouze-test.apk --apk-sha256 $ApkPin --probe-apk C:\Test\app-debug-androidTest.apk --probe-sha256 $ProbePin --psl C:\Test\public_suffix_list.dat --psl-sha256 $PslPin --candidate C:\Test\candidate --body-sha256 $ReviewedBody --attribution-sha256 $ReviewedAttribution --rights-reviewed --output C:\Test\recette-02 --consent-physical-recipe
```

Les variables doivent être renseignées à partir des preuves CI et de la revue indépendante, jamais calculées pour approuver automatiquement un fichier inconnu. Le dossier candidate contient source.hosts, candidate.txt, ATTRIBUTION.txt et review.json. La signature expérimentale locale reste temporaire ; aucun consentement VPN automatisé, aucune désinstallation automatique, aucune publication. Les rapports lient le corpus exact aux deux APK et aux 24 sondes. Une réussite ne démontre ni l'efficacité représentative ni l'autonomie énergétique à long terme. CI 347 en cours lors de la rédaction ; aucune recette physique constatée.

## Signature persistante des futures recettes privées — 17 décembre 2026

La CI536 reste la base de recette physique déjà livrée. Son certificat debug ne correspond pas à celui de CI515 : aucune mise à jour en place. Pour les prochaines versions privées, le constructeur local `scripts/build-j3-local-phone-preview.py` accepte une clé dédiée aux qualifications, conservée par l'opérateur hors dépôt, et une empreinte publique de certificat préalablement enregistrée. Les arguments sont `--qualification-keystore` et `--qualification-cert-sha256`, obligatoirement ensemble ; alias `pepouz-qualification`. Les mots de passe sont fournis uniquement à l'environnement local du processus via PEPOUZ_QUALIFICATION_STORE_PASSWORD et PEPOUZ_QUALIFICATION_KEY_PASSWORD, jamais dans la ligne de commande ni dans GitHub. Le constructeur retire ces variables de l'environnement Gradle et des processus de vérification. Il refuse un certificat différent, absent ou multiple, et consigne le certificat vérifié dans verification.json. Cette option ne doit jamais utiliser la clé de production. Elle est réservée au parcours local avec staging revu et SDK 35.0.0 ; elle ne confère aucune autorisation de publication.

Le mode debug sans clé persistante reste disponible pour la recette isolée et est explicitement marqué debug-unpinned. Une première installation avec le nouveau certificat peut nécessiter un appareil distinct ou une désinstallation volontaire après export des rapports. Ne pas supprimer automatiquement les données ni promettre une compatibilité rétroactive. La clé doit être sauvegardée hors ligne par l'opérateur ; ne jamais la partager avec ChatGPT ou la déposer dans le dépôt. La continuité de versionCode et l'identité du paquet doivent aussi être vérifiées. L'option reste à qualifier avec deux APK successifs signés par la même clé dédiée ; pas de création de clé de production ni de nouvelle livraison attestée par ce changement.

## Dernière campagne officielle — 17 décembre 2026

Référence stable : CI572 / 50030689761, commit 07e1060533e28e8d527cc6ef7a1fd47a3f29b1e2. CI569 / 50025227652 : PEPOUZ_OFFICIAL_ADS_FRESH_PASS sur émulateur avec serveur officiel G2, persistance et rejeu identique. Qualification HTTPS indépendante : 50014585405. Filter Lab : 50012080261. Ces preuves ne remplacent pas le renouvellement entre générations ni la qualification physique.

Pour le renouvellement G1 vers G2, utiliser uniquement les trois fichiers publics authentiques de la génération 1 : signed-advertising-public.der, signed-advertising-manifest.txt et signed-advertising-domains.txt. Chercher dans le répertoire Delivery-1 et ses sous-dossiers sur le PC opérateur. Ne transmettre ni clé privée ni mot de passe. Le script contrôle les trois empreintes préalablement approuvées et exige un APK de recette récent (CI572 ou ultérieure validée) avec VPN_RECIPE_ROUTE. L'ancien APK CI536 ne possède pas cette recette. Ne pas désinstaller une application existante automatiquement.

Après installation volontaire de l'APK technique correspondant, sur un appareil dédié autorisé en USB :

```powershell
adb devices -l
py -3 scripts/run-official-ads-renewal.py --seed "C:\\chemin\\vers\\dossier-G1" --serial SERIAL_ADB --report "C:\\Test\\official-renewal.json.txt" --consent-network
````

Le dossier de rapport doit exister ; le fichier rapport ne doit pas exister. Le script ne modifie pas les filtres installés, ne commande pas le VPN et ne signe rien. Il utilise un identifiant unique de campagne et refuse les entrées préexistantes. Conserver le rapport même en cas d'échec. Ne pas prolonger artificiellement la validité G1 : si elle a expiré, organiser une nouvelle génération signée par l'opérateur et une recette adaptée, avec autorisation. G2 expire le 30 décembre 2026 à 15:17 heure de Paris.

Regrouper la recette physique, les mesures comparatives et le renouvellement dans une seule campagne opérateur. Aucun résultat de cette campagne n'est encore attesté. La signature de qualification persistante a été vérifiée sur deux APK distincts en CI553 ; la mise à jour en place sur Android reste à vérifier. Les verrous de production restent actifs jusqu'à admission sur preuves.
