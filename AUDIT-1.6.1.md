# Pépouz’ 1.6.1 — chaîne de compilation et dépendances

Base GitHub : `9af438316ad53639977b4ae18ed8f784c97f9602` (1.6.0).

## Constats et modifications

* Les journaux de la CI 47006816124 signalent Node.js 20 pour checkout, upload-artifact, download-artifact et setup-gradle. Les six actions du workflow sont maintenant épinglées à des SHA de commit complets. Les fichiers action.yml (setup-gradle/action.yml pour Gradle) ont été consultés aux commits exacts : `runs.using` vaut `node24` pour chacun. Les commentaires indiquent les tags résolus, et scripts/action-pins.json constitue l'inventaire à réviser lors des mises à jour.
* `persist-credentials: false` sur tous les checkout ; permissions globales contents: read conservées. Le job release reste désactivé et dépend désormais aussi de dependency-audit. Aucun changement de secret.
* Cache Gradle partagé désactivé pour limiter la réutilisation d'entrées non contrôlées ; coût possible de durée CI. Le Cargo.lock versionné n'est plus remplacé par un artefact du job hôte. Les compilations natives conservent --locked. Le lockfile reste exporté pour inspection.
* Le contrôle statique vérifie les 19 références d'actions du workflow actuel contre l'inventaire et les 44 paquets externes du lockfile (source crates.io et format SHA-256). Il ne vérifie pas les archives téléchargées lui-même, ne constitue pas un parseur YAML général ni une barrière contre un auteur autorisé à modifier simultanément le workflow et l'inventaire.
* Job dependency-audit indépendant : installation de cargo-audit 0.23.0 avec --locked, Rust 1.93.1 uniquement pour le scanner ; compilation de l'application inchangée (1.85.1). Scan explicite du Cargo.lock versionné contre la base RustSec. Pas de continue-on-error ni d'exception d'advisory introduite. Les résultats restent visibles dans les journaux ; une erreur du scanner fait échouer le job, mais ne bloque pas la construction de l'APK de test. L'audit ne couvre pas automatiquement les composants Android/Gradle, la chaîne de compilation du scanner lui-même ou les vulnérabilités inconnues.

## Contrôles locaux exécutés

* 175776 assertions Java historiques et test du centre embarqué ; 8 tests Python historiques ; 9 nouveaux tests Python de politique ; contrôle branding OK.
* Lecture YAML locale et contrôle des sources/empreintes du lockfile : OK. Le moteur runtime n'a pas été modifié.
* Rust/Cargo, Gradle et SDK Android absents localement. RustSec **non exécuté** : aucune conclusion d'absence de vulnérabilité. Validation des nouveaux workflows, disponibilité et installation du scanner, compatibilité des actions, absence effective d'avertissement Node20, signature et taille du nouvel APK à confirmer dans la CI 1.6.1.
* Les quatre avertissements Lint historiques restent inchangés.

## Sources de vérification

- https://github.com/rustsec/rustsec/tree/e3cf3703ed640854af152d019c976ae78211aa22/cargo-audit
- https://blog.rust-lang.org/2026/02/12/Rust-1.93.1/
- https://github.com/rustsec/advisory-db
- Dépôts officiels des six actions, commits dans scripts/action-pins.json.

La compilation reste dépendante des services GitHub, du runner ubuntu-latest et des registres/outils distants. La reproductibilité binaire et l'audit indépendant ne sont pas établis. Avant publication, examiner tout résultat RustSec, auditer aussi Gradle/Android, vérifier les secrets et la signature officielle ; ne pas ignorer silencieusement les alertes.

## Vérification de la CI 1.6.1 — 3 décembre 2026

Commit GitHub `60dde2099acbfca7a2f6b6d26fac3000894bfee3`, exécution [47010175038](https://github.com/aurelien8485838/Pepouz/actions/runs/47010175038).
Les sept jobs actifs ont réussi et `release` a été ignoré.

- `host-test` (143925672548) : 7 tests Rust, smoke JNI et 48 échanges DNS JNI (16 multisessions + 32 pipeline). `android-build` (143926481568) : 175776 assertions Java, test du centre embarqué, 8 tests Python de packaging et contrôle branding. `dependency-audit` (143925672929) : 9 tests Python de politique, 19 références à 6 actions épinglées, 44 paquets externes crates.io.
- Les six manifestes officiels aux SHA de l'inventaire déclarent `node24`. Les sept journaux actifs ne montrent aucun avertissement Node.js 20. Le téléchargement des artefacts émet encore un avertissement Node `DEP0005` sur l'API `Buffer()`, sans échec ni écart d'intégrité lors de cette exécution.
- Les ZIP des artefacts APK, Lint et Cargo.lock passent le contrôle d'intégrité et concordent avec les SHA-256 GitHub. Le verrou exporté correspond octet pour octet au fichier versionné. Les XML Lint debug et release signalent chacun 0 erreur et 4 avertissements historiques (2 `IconXmlAndPng`, 2 `MonochromeLauncherIcon`).
- APK de test (artefact 15672584584) : 2 532 137 octets, SHA-256 `948765a668b8047f86a20d01df44153d910cc6e6ef6d36980209477ccb8f83e8`. SHA-256 du ZIP : `3f2a991fda440b9a5502ea2fd236553b2a84c74c03f53de0710c8e145eb3888d`. `aapt` confirme `fr.pepouz.app`, 1.6.1/23, API 26 à partir du minimum et cible 35. `apksigner` confirme v2 avec certificat Android Debug. `zipalign -c -P 16 -v 4`, le contrôle d'architecture APK et les 4 segments ELF LOAD par bibliothèque ont été revérifiés localement pour arm64-v8a, armeabi-v7a, x86 et x86_64. Le build release de cette CI est non signé.
- Cargo-audit 0.23.0 a chargé 1596 avis et inspecté 45 entrées du verrou, projet compris. Aucun avis de type vulnérabilité bloquante n'a été affiché. Les neuf avertissements d'insécurité mémoire `RUSTSEC-2026-0574` à `RUSTSEC-2026-0582` portent tous sur `heapless 0.8.0`, avec remède annoncé à partir de 0.9.4. Le statut vert autorisait cette catégorie par défaut. L'installation verrouillée du scanner signale aussi le retrait de `pin-project-lite 0.2.17`, qui relève du verrou du scanner et ne figure pas dans celui de Pépouz’.

## Correctif local de validation 1.6.1

- `smoltcp 0.13.1` permet de verrouiller `heapless 0.9.4`. La résolution Cargo modifie uniquement ces deux versions et leurs empreintes. Smoltcp requiert désormais Rust 1.91 minimum. Le moteur utilise Rust 1.93.1, déjà épinglé pour le scanner. Les builds Cargo restent verrouillés.
- L'option `--deny unsound` rend désormais bloquante la catégorie des avis observés dans la CI. Aucun avis n'est exclu. La publication officielle reste désactivée.
- La Charte V2 PDF de l'archive de passation diffère du fichier Git. Les sources communes correspondent pour tous les autres chemins. Le correctif conserve le PDF versionné et ajoute les cinq fichiers de passation absents de main.
- L’assemblage sur un SDK local contenant uniquement Build Tools 35.0.0 a révélé que le défaut d’AGP 8.7.3 est 34.0.0. Le workflow installe désormais explicitement les deux versions, 34.0.0 pour AGP et 35.0.0 pour vérifier les APK. Gradle 8.9, le NDK 27.2.12479018 et la plateforme 35 restent épinglés. Le module app ne déclare aucune dépendance Java externe directe. RustSec porte sur le Cargo.lock applicatif. L'analyse des dépendances transitives de l'outillage Android et du scanner reste distincte.
- Vérifiés localement : 175776 assertions Java et test du centre embarqué, 17 tests Python, branding et contrôle supply chain, 7 tests Rust avec `--locked`, smoke JNI et 48 échanges avec `-Xcheck:jni`. JDK local 21.0.13 avec compilation Java ciblant 17, Python 3.12.14 et Rust 1.93.1. La CI historique utilisait JDK 17 et Rust 1.85.1 pour le moteur.
- RustSec local : cargo-audit 0.23.0, base RustSec `95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b`, 1596 avis chargés. Avec `--deny unsound`, le verrou du commit distant échoue (code 1, neuf avis bloqués). Le verrou corrigé passe (code 0, aucun avis affiché sur ses 45 entrées).
- Compilation locale `--locked --release` des quatre ABI avec NDK 27.2.12479018 : 4 segments ELF LOAD alignés à 16 Kio par bibliothèque. Gradle 8.9 a terminé `lintDebug`, `lintRelease`, `assembleDebug` et `assembleRelease`. Les rapports XML comptent 0 erreur et les 4 avertissements historiques par variante. Gradle a empaqueté les bibliothèques locales sans les dépouiller de leurs symboles. Les deux APK passent l'intégrité ZIP, le contrôle des quatre ABI et l'alignement 16 Kio.
- APK debug local du correctif : 2 443 945 octets, v2 vérifiée, SHA-256 `cd6eb19cdfb7be48bb6efded3ac7763e55816ffc3b6a4a56357d86b9d65a264c`. APK release local non signé : 2 381 157 octets, SHA-256 `b229624d04e48a68fdc0efcad35be3f3227b72025eea8cfd8760971b0030068a`. Les deux mesures sont sous 5 Mio.
- Restent à vérifier sur la révision corrigée : GitHub Actions et le véritable passage TUN sur Android. La signature officielle reste en dehors de cette validation. Le protocole 1.6.2 est préparé dans `docs/codex/FEUILLE-DE-ROUTE.md`.
