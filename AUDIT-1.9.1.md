# Pépouz’ 1.9.1 — prévalidation de la RC, sécurité de l'outillage

3 décembre 2026. Base distante `7c30dcc3579e2cfec3f32e1cb2b629243fd33cfb`, branche `codex/preparation-1.9.0`. Main reste à `60dde2099acbfca7a2f6b6d26fac3000894bfee3`. La candidate 1.9.1/30 est locale ; aucun push, merge, tag ou publication. Le numéro 1.9.1 est choisi pour ne pas déclarer prématurément une RC et conserver le format de version numérique exigé par le mécanisme de mise à jour.

## 1. Preuves de la CI 1.9.0

Exécution [47108825133](https://github.com/aurelien8485838/Pepouz/actions/runs/47108825133) : les sept jobs actifs ont réussi, release ignorée. Logs examinés : dependency-audit 144261736136, host-test 144261736353, quatre ABI 144262021734/144262021882/144262021910/144262021916, android-build 144262690158. 348883 assertions Java, 65 tests Python, 7 tests Rust, 48 échanges DNS JNI avec Xcheck, 4 segments ELF LOAD par ABI. RustSec strict `--deny warnings` : 1597 avis chargés, 45 entrées analysées, aucun avis affiché. Installation du scanner : avertissement pin-project-lite 0.2.17 yanked, sans présence dans le lockfile app. Téléchargement d'artefacts : avertissement Buffer() DEP0005. Aucun avertissement Node20 retrouvé.

APK debug 2447345 octets (2,334 Mio), SHA-256 `a85e58d7b7cfceb7055fd80e7ee2d5f835245ee1fb507744a054046d6a54f5d1`. Artefact 15722130040, SHA-256 archive `883c0b7d1bacdcf9fbb67332e8d8d4868ff89ff6f0c8139fd06d59c056553277`. Archive contrôlée, empreinte APK égale au manifeste, CRC, architecture ELF, fichiers .so stockés aux offsets ZIP multiples de 16384, alignement ELF contrôlé localement avec readelf. Signature v2 vérifiée en CI uniquement. Lint (15720198765, SHA-256 archive `347d1623e28fa1f9667d9920e55efc965e7e25ea7942eaf7dd6161f1b8c3f03f`) : 0 erreur et 4 avertissements par variante (2 IconXmlAndPng, 2 MonochromeLauncherIcon). Les huit avertissements UI de la 1.8.0 ont disparu. Le verrou exporté 15720529627 est identique au verrou applicatif du ZIP source ; empreinte de l'archive `f339b0a0b5263dc2580af7ee7261df0599d2539c18c3cab785ca51142504b1b0` vérifiée. Aucune preuve physique nouvelle.

## 2. Audit du graphe réel de compilation 1.9.0

Le rapport `security/gradle-build-environment.txt` dans l'artefact Lint contient Gradle 8.14.8 / AGP 8.7.3. Les configurations debugRuntimeClasspath et releaseRuntimeClasspath n'ont pas de dépendance externe déclarée. Le graphe d'outillage contient notamment ces coordonnées sélectionnées :

| Composant | Version réelle 1.9.0 | Avis connu |
|---|---|---|
| com.google.protobuf:protobuf-java | 3.22.3 | CVE-2024-7254, corrigé en 3.25.5 sur la ligne 3.x |
| org.apache.commons:commons-compress | 1.21 | CVE-2024-25710 et CVE-2024-26308, versions affectées jusqu'avant 1.26 |
| commons-io:commons-io | 2.13.0 | CVE-2024-47554, corrigé à partir de 2.14.0 |

Le graphe contient aussi Netty, gRPC, BouncyCastle et d'autres modules. Cette liste d'exemples n'est pas un audit exhaustif. La présence d'une version affectée ne prouve pas l'atteignabilité d'un chemin vulnérable dans cette compilation, encore moins dans l'APK. Ne pas déclarer tous les problèmes corrigés sur la base de cette liste.

Sources :
- https://developer.android.com/build/releases/agp-8-13-0-release-notes (AGP 8.13.2, Gradle min. 8.13, JDK17, Build Tools35.0.0, API max 36.1)
- https://github.com/protocolbuffers/protobuf/security/advisories/GHSA-735f-pc8j-v9w8
- https://github.com/advisories/GHSA-4265-ccf5-phj5
- https://github.com/advisories/GHSA-4g9r-vxhx-9pgx
- https://github.com/advisories/GHSA-78wr-2p64-hpwj
- https://mvnrepository.com/artifact/com.android.tools.build/gradle/8.13.2/dependencies (source secondaire, indique protobuf-java 3.25.5, à confirmer dans le graphe réel ; POM Google inaccessible lors de la consultation)
- https://google.github.io/osv.dev/post-v1-querybatch/ (contrat API, ordre de réponse et pagination par requête)
- https://docs.gradle.org/current/javadoc/org/gradle/api/artifacts/result/ResolutionResult.html

## 3. Changements de la candidate

- Migration AGP 8.7.3 → 8.13.2, Gradle 8.14.8, Java 17 cible, SDK35, minSdk26 et NDK inchangés. AGP 8.13.2 est une version de la branche 8.x, pas la dernière version majeure. Ce choix limite les changements structurels et vise à sortir des versions anciennes de dépendances. Aucun forçage transitif arbitraire, aucune nouvelle permission, aucune bibliothèque runtime ajoutée. Pas de modification Java, Rust, interface, images ou filtre. Compatibilité de compilation et versions Maven sélectionnées à confirmer, aucune affirmation de résolution effective de tous les CVE.
- `exportSecurityInventory` utilise `ResolutionResult` : identifiants Maven réellement sélectionnés des classpaths buildscript racine/app et debug/release runtime, refus de résolution incomplète ou composant externe non Maven identifié. Exporte JSON trié. Refus des dépendances fichier directes dans ces configurations. Les rapports texte historiques restent disponibles. La garde Python exige AGP 8.13.2 et protobuf-java 3.25.5+ sur la ligne 3.25, ainsi que deux configurations runtime vides. Si le graphe contient une autre version, examiner et justifier avant modification de la garde.
- `scripts/audit-maven.py` (bibliothèque standard Python) interroge OSV depuis la CI, par lots de 50 coordonnées, pagination par requête, 30 s de timeout de socket, limites de volume et de pages, refus des redirections. Conserve la version et les scopes par coordonnée, les identifiants d'avis, le SHA-256 de l'inventaire et l'heure de scan ; status clear/findings/incomplete. Codes 0/1/2. Les erreurs, avis et réponses incomplètes sont bloquants ; aucune exemption. Le job Android exporte d'abord l'APK debug si la compilation est valide, puis audite, puis exporte les rapports Lint/sécurité même en cas d'échec. Ne pas utiliser un APK issu d'une CI en échec comme release. Le job release reste désactivé et dépend toujours du job Android et RustSec.
- Requête OSV : seulement coordonnées publiques Maven de l'outillage, aucune donnée du téléphone, domaine filtré ou identifiant utilisateur. Ce contrôle n'est pas une nouvelle fonction réseau de l'application. OSV ne fournit pas de garantie contre les vulnérabilités inconnues ; il ne couvre pas automatiquement les composants intégrés/shadés, les autres configurations, le SDK, Gradle ou le scanner lui-même. Pas de preuve de reproductibilité binaire. L'export est effectué après résolution et le scan après assemblage : il ne constitue pas un sandbox de compilation. Pas de secrets utilisés par cette CI de développement.
- `docs/VALIDATION-RC.md` définit la porte de preuve RC et les contrôles physiques manquants. Le protocole bêta historique reste applicable. Documentation de compilation actualisée.

## 4. Contrôles effectués ici

Java (JDK 21 ciblant 17) : 348883 assertions historiques et runner du centre embarqué. Python : 85 tests (10 packaging, 7 rapports Gradle, 20 nouveaux audit Maven, 15 confidentialité, 24 UI, 9 supply chain). Nouveaux tests simulés : graphes manquants, versions anciennes, doublons, absence protobuf, AGP inattendu, runtime externe, schéma/coordonnées, avis, pagination, erreurs HTTP simulées, résultat incomplet, état de sortie/rapport et garde du workflow. Branding 25 XML / 15 PNG, six actions épinglées / 19 références / 44 dépendances registry, YAML et verrou de publication. Les tests de politique Python ne sont pas un test de Gradle ou de l'API réelle.

Rust, Cargo, SDK Android, Gradle et apksigner non disponibles dans l'environnement de travail. Scan OSV réel, graphe 1.9.1, compilation, RustSec, Lint, JNI, APK candidat et tests physiques non exécutés. Aucun APK 1.9.1 livré. Une CI rouge peut révéler de nouveaux avis ou une incompatibilité ; elle est un résultat à traiter, pas à masquer.

## 5. Intégration et décision

Patch cumulatif de cette étape uniquement depuis `7c30dcc3579e2cfec3f32e1cb2b629243fd33cfb`, créer `codex/preparation-1.9.1`, appliquer avec `git apply --check` puis `git apply`, commit et push par le propriétaire. Pas de tag. Les fichiers préexistants modifiés ont été confrontés à leurs SHA de blob distants. La divergence documentaire historique `docs/branding/CHARTE-V2.pdf` dans le ZIP (charte du dossier original, différente du PDF Git) est conservée ; le patch ne touche pas ce fichier. Consulter `docs/VALIDATION-RC.md` et ne pas promouvoir avant preuve et décision explicite.
