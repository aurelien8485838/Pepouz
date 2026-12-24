# Audit 21f143 — J2 : coût des sommes de contrôle UDP/TCP

Base 21f142 : trois SHA-256 conformes ; dépôt temporaire reconstruit depuis le ZIP, HEAD local 261fac8cb474c31891c3a02af53f50c792568e08, non distant. git ls-remote échoue (DNS GitHub). Référentiel V1.1 inchangé.

## Modification et arbitrage
La boucle Packet.checksum conserve le chemin historique pour les longueurs <=64 et sépare mots complets et octet impair au-delà. Aucune modification du contrôle d'intégrité, de la taille MTU, du filtrage, des copies de propriété des paquets, des permissions ou dépendances. Aucun tampon partagé ajouté. Les copies mémoire nécessaires à l'isolation du lecteur TUN et des travailleurs sont conservées. 20000 comparaisons supplémentaires sur tranches arbitraires avec oracle indépendant ; benchmark hôte ajouté.

## Mesures
OpenJDK 21.0.12.1, javac --release 17, heap 128 Mio, trois chauffes et cinq mesures de 200000 opérations par taille et JVM, trois répétitions, ordre alterné, 32/128/512/1472 octets plus octet impair alterné, offsets et pseudo-en-têtes variés. Compiler Dns.java et Packet.java de chaque version séparément avec tests/PacketChecksumBenchmark.java (package fr.pepouz.app), exécuter java -Xms128m -Xmx128m -cp <classes> fr.pepouz.app.PacketChecksumBenchmark. Sommes agrégées identiques pour chaque taille. Premier essai sans seuil conservé dans les preuves (non retenu). Médianes des médianes de la seconde campagne :

| Taille | Base ns/op | Candidate ns/op |
|---|---:|---:|
|32|14,50|15,88|
|128|41,12|35,05|
|512|149,01|114,85|
|1472|420,06|312,89|

Variabilité notable, notamment une répétition 512 plus lente. +9,5 % à 32, -14,8 % à 128, -22,9 % à 512, -25,5 % à 1472. Temps muraux synthétiques, pas temps CPU, latence DNS réelle ou énergie. Seuil 64 et maintien provisoire sont des choix techniques expérimentaux ; aucune qualification Android. Pas de réduction d'allocations revendiquée. Revenir au chemin historique si profil de trafic réel défavorable. Comparer également à la candidate 21f141 pour le cache.

## Contrôles
Suite JVM lancée mais interrompue par limite de durée après SecurityRulePublicationTest ; pas de succès intégral déclaré. Avant interruption, PacketRobustnessTest 120430 assertions, validation UDP 106, IPv6 10053, TCP framing 48 assertions + campagnes mutées, tests cache et autres contrôles exécutés (log brut). Aucun échec explicite observé dans la portion exécutée. CI checks 23/23, supply-chain 9/9, branding et contrôle source conformes. Pas de nouvelle exécution Pépouz’ Filter Lab (inchangé), Rust/JNI/Android/Lint/RustSec, Windows ni recette physique. Aucun APK produit. Aucun push, publication, dépense ou admission officielle. J2 ouvert.
