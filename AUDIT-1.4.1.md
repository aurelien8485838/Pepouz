# Audit de fusion — Pépouz’ 1.4.1

## Provenance
Dernier commit GitHub vérifié : `809cd2e3ff32ba161035648aeb4c87cc2721617c` (Pépouz’ 1.4.0 DNS filtering). Android CI 46990832305 et TCP experimental 46990832277 : tâches réussies, release volontairement ignorée. La base locale est le ZIP 1.4.0 précédemment livré; les 17 blobs des fichiers de base modifiés concordent exactement avec le dépôt distant. Il ne s'agit pas d'un clone exhaustif de tous les fichiers. Les résultats GitHub 1.4.0 ne certifient pas la nouvelle 1.4.1.

## Modifications
- Identifiant unique `fr.pepouz.app`, versionCode 12, versionName 1.4.1. Suppression du flag et du suffixe de variante. Bibliothèques JNI des quatre ABI exigées dans Debug et Release. Règle R8 de conservation JNI maintenue. Rust et Cargo.lock inchangés.
- Un seul workflow Android CI, réutilisant les étapes Rust/JNI et compilation native validées précédemment, assemble Debug/Release, contrôle Lint, ELF/zipalign, signature Debug, contenu des deux APK et taille < 5 Mio; téléverse uniquement l'APK Debug universel et son empreinte en tant qu'artefact de test. Release officielle toujours verrouillée, prête à récupérer les mêmes bibliothèques quand autorisée après validation.
- Santé TCP propre à chaque tunnel, transitions STARTING/READY/DEGRADED/STOPPED; READY après deux initialisations réussies, défaillance irréversible jusqu'au nouveau tunnel. En cas d'erreur détectable, arrêt logique des deux workers, file TCP fermée, statut et notification explicites. Le traitement UDP continue sans dérivation des paquets TCP vers un autre DNS. Les clients TCP peuvent expirer; pas de conversion de transport. Les crashes natifs fatals ne sont pas récupérables par ce mécanisme.
- Diagnostics quatre canaux et état TCP, filtres 1.4.0 et identité V2 inchangés. Mises à jour sur le paquet principal, contrat de fichiers historiques conservé. Aucune migration des préférences de l'ancienne variante `.tcp`.

## Contrôles locaux
20 540 assertions Java (20 412 de 1.4.0 + 128 tests de santé TCP : transitions, 100 courses concurrentes, erreurs de démarrage et polling avec faux moteur et worker réel). 8 tests Python de packaging. Branding : 24 XML, 15 PNG, 12 contrastes. YAML chargé, un seul workflow, verrou de release contrôlé. Pas de SDK Android, Gradle, NDK ou Rust installés localement. Pas de compilation Android/Rust/JNI 1.4.1 ou de test sur téléphone. Voir TESTS.txt.

## Limites et décisions
La variante UDP séparée n'est plus construite. Le repli est un mode dégradé local, non une nouvelle variante et non une promesse de protection TCP. Les anciennes ressources d'icône sont conservées; les avertissements Lint historiques restent à recontrôler. Fragmentation, DNS privé, faux positifs et performances réelles à traiter. Les sources historiques sous `experimental/smoltcp` et le nom de bibliothèque `libpepouz_tcp.so` sont conservés pour éviter un changement inutile de JNI. Aucun binaire ni secret dans le ZIP. Pas de publication, pas de modification directe du dépôt.
