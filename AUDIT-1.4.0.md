# Audit et première évolution du filtrage — Pépouz’ 1.4.0

## Base vérifiée
Dépôt aurelien8485838/Pepouz, commit 599560ec52d579af20c321bce9490ac9e6a897b7.
- Android CI https://github.com/aurelien8485838/Pepouz/actions/runs/46989096858 : succès, release ignorée.
- TCP experimental https://github.com/aurelien8485838/Pepouz/actions/runs/46989096841 : succès (hôte, 4 ABI et APK expérimental).
- Journaux : 384 assertions Java, 8 tests Python, 7 tests Rust, JNI smoke, 16 échanges multisessions et 32 pipelinés; 24 XML, 15 en-têtes PNG et contrôle graphique; 4 segments ELF alignés par ABI; zipalign 16 Kio et signature v2 contrôlés en CI.
- Rapports Lint 15662702967/15661909524 : 0 erreur, 4 avertissements par variante (2 IconXmlAndPng, 2 MonochromeLauncherIcon). Icônes de compatibilité et v33 monochromes conservées, aucune suppression de contrôle Lint. Actions Node 20 dépréciées; migration à traiter séparément.
- Artefacts APK 15662602932 et 15664445554 : SHA-256 des ZIP identiques aux empreintes GitHub, CRC ZIP/APK valides; normal 174572 octets (SHA256 bda967e9f553755c81c2be894fce4c1ad54967b9b06d3a5be6d41d98f3458215), TCP 2481201 octets (SHA256 d24939d55f2cdb77412a2c0ff43430d313b8ab3ff60753900194b655b22cee0f), concordant avec le fichier SHA256 du TCP. Zéro .so dans normal, quatre dans TCP. Signature v2 vérifiée en CI, non revérifiée cryptographiquement ici.
- Source reconstruite depuis ZIP Pépouz’ 1.3.6 + correctif Android. Les huit blobs préexistants modifiés par la 1.4.0 (RuleParser, Rules, Net, build.gradle de l'app, test.sh, README, TESTS, VALIDATION) correspondent au dernier commit distant. Le reste n'a pas été comparé individuellement.

## Évolution 1.4.0
- `RuleParser` analyse blocages et exceptions dans une seule lecture bornée (16 Mio, 4096 octets par ligne, 400 000 entrées uniques par ensemble). BOM initial, CRLF, hôtes IPv4/IPv6 nuls/loopback et alias multiples; ignore commentaires, règles non prises en charge, lignes trop longues. Pas de prise en charge complète des règles Adblock, regex, modificateurs ou CNAME.
- `FilterIndex` réduit les suffixes redondants; exceptions prioritaires, y compris pour un nom de requête ayant un préfixe hors grammaire des règles. Index immuable publié via référence volatile. Test différentiel synthétique : 600 règles de blocage -> 300, 20 000 décisions identiques sur corpus testé. Aucune conclusion de gain mémoire ou latence réel.
- `Rules` valide au moins 1000 entrées uniques avant d'installer un téléchargement; construit l'instantané complet avant écriture AtomicFile; publie le nouvel instantané après écriture. Une liste persistée invalide entraîne un retour aux règles locales et aux exceptions utilisateur, avec indication dans les préférences. La persistance Android et les erreurs disque réelles restent à tester.
- Version 1.4.0, versionCode 11; identité V2, packages et architecture JNI inchangés, deux builds distincts, pas de dépendance ajoutée ni télémétrie; publication toujours bloquée.

## Validation locale 1.4.0
20 412 assertions Java (384 historiques + 20 028 filtrage, dont 20 000 comparaisons), 8 tests Python, branding statique (24 XML, 15 en-têtes PNG, 12 contrastes) réussis. 260 000 entrées aléatoires/mutées dans les suites historiques, 40 000 mises à jour concurrentes des compteurs. Voir TESTS.txt.

## Limites / prochain jalon
Le SDK Android, Gradle et Rust ne sont pas disponibles ici. Aucun APK 1.4.0 ni exécution native/Android 1.4.0. Aucun téléchargement de liste réelle ou mesure de gain publicitaire sur appareil pendant ce développement. Règles à suffixes uniquement; DNS privé, CNAME, réponses tronquées, fragmentation, listes non prises en charge et faux positifs à étudier. Tests de recette dans docs/TEST-FILTRES-1.4.0.md. Le code ne doit pas être publié comme stable. Les tests de la version 1.3.6 ne remplacent pas la validation 1.4.0.
