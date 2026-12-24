# Pépouz’ 1.6.4 — tests de sécurité approfondis et outillage

Candidate 1.6.4/26, basée sur le commit distant `3ac4f4f933d2cc268f090ad9a5b3f003b2a4bb8b` (`codex/preparation-1.6.3`). Main reste en 1.6.1. Publication officielle verrouillée. Aucun push, merge ni test physique effectué ici.

## Validation distante 1.6.3

CI [47093644637](https://github.com/aurelien8485838/Pepouz/actions/runs/47093644637), sept jobs actifs réussis, release ignorée. Logs : 276312 assertions Java, 29 Python (8 packaging, 12 confidentialité, 9 supply chain), 7 Rust et 48 échanges DNS JNI avec `-Xcheck:jni`. RustSec `--deny warnings` : 1597 avis chargés, 45 paquets, aucun avis affiché. Les journaux n'affichent pas de dépréciation Node20 ; DEP0005 Buffer() et le retrait de pin-project-lite 0.2.17 dans le verrou du scanner persistent. Les quatre compilations NDK signalent quatre segments LOAD alignés par ABI. Lint XML debug et release : 0 erreur, 2 IconXmlAndPng + 2 MonochromeLauncherIcon chacun.

Artefacts APK 15711242715, Lint 15711018177 et Cargo.lock 15711914134 : ZIP CRC et SHA256 concordants avec GitHub. Le verrou exporté correspond exactement à la source. APK debug : 2443697 octets, SHA256 `a24249f433ad23bb3154346009ba56cb1b4b0ec551013f63a3c49a1a0868591f`. Le checksum fourni correspond ; signature v2 contrôlée en CI (apksigner absent localement), quatre architectures et alignement ELF et ZIP 16 Kio revérifiés localement. Pas de preuve de signature officielle ni de recette Android physique.

## Audit et corrections 1.6.4

- Net.copy : une lecture qui ne progresse pas (retour 0 contraire au contrat d'InputStream pour un tampon non vide) pouvait prolonger indéfiniment la boucle. Rejet explicite des retours invalides, interruption vérifiée avant et après lecture, limite négative refusée. Les lectures normales et limites de taille ne changent pas. Une lecture bloquante reste soumise au timeout de la connexion ; aucune garantie de délai absolu n'est ajoutée.
- Contrôle APK : refuse désormais tout nom d'entrée dupliqué, pas seulement les bibliothèques natives, et les chemins absolus, antislash ou segment `..`. Ceci durcit la vérification d'artefacts CI, sans prétendre remplacer apksigner.
- Campagne JVM déterministe hors ligne : 10000 listes de règles aléatoires (jusqu'à 1024 octets), 10000 scénarios d'isolation du cache (transaction incorrecte rejetée, cache positif, copie de sortie), limites de flux, lecture sans progression, interruption et ligne de règles trop longue. 60016 nouvelles assertions. Contrôle négatif : la suite ajoutée, rejouée avec les sources 1.6.3 non corrigées, échoue explicitement sur le flux sans progression (Expected IOException), sans blocage du test ; le même test réussit sur 1.6.4. Ne prouve pas une absence de vulnérabilité ou une résistance à toutes les entrées.
- Gradle 8.9 présente des avis de sécurité publiés par son mainteneur. Le candidat utilise Gradle 8.14.8 (19 novembre 2026), version 8.x contenant les correctifs de novembre, sans changer AGP 8.7.3, JDK 17 cible, SDK/NDK ni le verrou Rust. La compatibilité de ce couple Gradle/AGP n'est pas démontrée ici ; AGP 8.7 documente Gradle 8.9 comme minimum. Les deux jobs Gradle et la recette Windows sont ajustés. Si la CI échoue, analyser l'incompatibilité et choisir une paire corrigée compatible ; ne pas rétablir silencieusement l'outil vulnérable.
- Les avis concernent l'outillage de compilation (résolution de dépôts, vérification, communication daemon, etc.), non une vulnérabilité Android démontrée de Pépouz’. Les dépôts déclarés sont Google, Maven Central et Gradle Plugin Portal ; aucun dépôt SFTP n'est déclaré. Runner éphémère, cache partagé désactivé et --no-daemon conservés. Cela réduit certaines expositions sans les annuler.
- AGP 8.7.3 reste épinglé ; aucun module Java externe direct n'est déclaré dans app/build.gradle. Ajout en CI de rapports de version, buildEnvironment et classpaths runtime debug/release, vérifiés par un garde statique des rapports texte. Refus des rapports manquants/incomplets, dépendances runtime visibles, résolution FAILED ou version d'outil inattendue. Ces rapports seront exportés avec Lint. Le garde n'est ni un SBOM complet ni un scanner CVE : les graphes réels et leur analyse transitive restent à faire après CI. La vérification cryptographique indépendante des artefacts Maven/Gradle reste à réaliser ; ne pas confondre inventaire et provenance. Pas de nouvelle bibliothèque de production ni permission.

Sources publiques consultées :
- https://docs.gradle.org/8.14.8/release-notes.html
- https://github.com/gradle/gradle/security/advisories
- https://developer.android.com/build/releases/agp-8-7-0-release-notes
- https://docs.gradle.org/current/userguide/dependency_verification.html

## Tests et limites

Java 21.0.12.1 ciblant Java 17 : 336328 assertions (276312 historiques + 60016 nouvelles), centre de tests simulé réussi. Python : 38 tests (10 packaging, 12 confidentialité, 7 inventaire Gradle sur fixtures, 9 supply chain), branding, contrôle 19 références / 6 actions épinglées / 44 paquets externes Rust, lecture YAML et diff --check. Gradle, Cargo, Android SDK/NDK et PowerShell absents localement : aucun build Gradle 1.6.4, inventaire réel, scan RustSec, Rust/JNI, Lint ni APK 1.6.4 revendiqué. Aucun test réseau réel ni physique. Le manifeste, les permissions, le moteur Rust, le filtrage DNS et les ressources V2 restent inchangés.

Le ZIP source est construit depuis la 1.6.3 fournie. Les fichiers préexistants modifiés ont été confrontés à leurs SHA de blob GitHub avant édition ; toute l'arborescence distante n'a pas été vérifiée. Le PDF de charte V2 local conserve la divergence documentaire connue (blob local 67e3bdd1825efe2a105776f48b1c630454eb1cff contre distant 46e1d6673ec26f6237ceed04cb6fdaaf6531ac43) ; le patch ne touche pas ce fichier. ZIP et patch vérifiés sur une reconstruction propre de la base de travail : git apply --check, application, contrôle CRC et comparaison des 241 fichiers octet par octet.

## Critères avant 1.7.0

Exiger CI complète, inventaires Gradle réels et revue des dépendances transitives de l'outillage (avis publics et provenance), signature APK de test, SHA256, taille, alignement, quatre ABI, absence de régression Lint et recette Android. Rejouer sur Redmi les quatre canaux UDP/TCP v4/v6, blocage explicite, exceptions, exclusions, transitions réseau, veille, restauration, rapports/copie/partage, mesures PSS et endurance. La mise à jour sécurisée 1.7.0 et la publication restent conditionnées à ces validations, aucune promotion automatique.
