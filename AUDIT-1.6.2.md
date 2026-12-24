# Pépouz’ 1.6.2 — validation des datagrammes UDP du VPN

Candidate locale 1.6.2/24, dans le worktree `codex/preparation-1.6.2`, à partir de main `60dde2099acbfca7a2f6b6d26fac3000894bfee3` et du correctif 1.6.1 validé localement (arbre `6082215085523cb983b043d6d38b8fd63eab3199`). Main est toujours en 1.6.1 et le correctif 1.6.1 attend sa CI propre. Le patch candidat est cumulatif et s'applique sur main à ce commit.

## Contrôles d'entrée

Le parseur UDP vérifie la MTU de 1500 octets, le checksum d'en-tête IPv4 et les bits de fragmentation avant de copier la charge DNS. Il vérifie le checksum UDP avec le pseudo-en-tête et la longueur UDP pour les deux familles. Le checksum UDP omis reste admis en IPv4. En IPv6, il est requis même si des extensions autorisées précèdent UDP. Les paquets rejetés restent des compteurs locaux. Le chemin IPv4 distingue le drapeau réservé des fragments dans les diagnostics.

La MTU est partagée avec le TUN, la validation TCP, les diagnostics et le plafond des réponses UDP. Le chemin TCP conserve ses contrôles. Les options IPv4 admises précédemment et les extensions IPv6 déjà prises en charge restent admises si le paquet est valide. Les vrais fragments sont rejetés et aucun état de réassemblage n'est alloué. La destination DNS, les règles de filtrage, les files et le repli restent les mêmes. Le coût ajouté est borné par la MTU.

## Recette Android avant promotion

Sur un appareil de recette, utiliser Termux non exclu et les quatre commandes UDP/TCP IPv4/IPv6 de `docs/codex/HISTORIQUE.md`. Tester une résolution permise, un blocage et une exception. Vérifier les compteurs avant/après, puis répéter après une transition Wi-Fi/mobile et après redémarrage du VPN. En particulier, confirmer que les paquets UDP légitimes observés à la frontière TUN passent les nouveaux contrôles, y compris selon la version Android et ses mécanismes de calcul de checksum. Reporter les anomalies et les mesures de reprise et latence avec les conditions de test. Les tests hôte et les assemblages locaux ne mesurent pas ce comportement.

## Résultats locaux du 3 décembre 2026

- JDK 21.0.13 ciblant Java 17 : 175 882 assertions Java, dont 106 nouvelles sur UDP. Les fixtures historiques de paquets ont reçu des checksums valides. Python 3.12.14 : 17 tests, puis contrôles branding et chaîne de compilation réussis.
- Rust 1.93.1 : 7 tests verrouillés, smoke JNI et 48 échanges DNS avec `-Xcheck:jni`. Cargo-audit 0.23.0, base `95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b` : sortie 0 avec `--deny unsound`, sans avis affiché. Les quatre bibliothèques NDK du correctif 1.6.1 ont été réutilisées après vérification que leurs sources et leur verrou sont identiques, puis revérifiées pour l'alignement ELF.
- Gradle 8.9 : builds debug et release non signé, 0 erreur et 4 avertissements Lint historiques par variante. Le contrôle ZIP, les quatre ABI et l'alignement 16 Kio passent pour les deux APK. Gradle a empaqueté les bibliothèques locales sans les dépouiller. Debug v2 vérifié.
- Debug local : 2 443 949 octets, SHA-256 `09c8973564b0d93afcb767ad9b8c693d2b389a22c37dd7f4beac611bf9ac69c9`. Release locale : 2 381 161 octets, SHA-256 `ee697f6fe611ad9087e3b98b5fc1771e1a5702acc128afeb05be871b6841816c`. La CI de la candidate et la recette physique restent à effectuer.
