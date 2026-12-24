# Audit 21f53 — politique des rapports de panne consentis

6 décembre 2026. Jalon 1/4, J1.10, Q76/Q78/A06/A07. Base locale synthétique issue de 21f52, sept empreintes vérifiées. Distant stable `9e0ab33e49e714443559ada06283daa04d117543` inchangé, vérifié par comparaison ; pas de filiation distante ni d'écriture distante.

## Modifications et décisions
- `CrashReports` : vocabulaire fermé, aucune exception brute ni texte libre, refus de consentement positif et de collecte sans transport, contrôle état et version, consentement explicite et retrait atomique sur le stockage confirmé. Aucun raccordement à l'application ni transport réel. Les tests injectent un transport synthétique exclusivement.
- `LocalCrashReportStore` : préférence privée unique canonique, contrôle de taille et de cohérence, commit confirmé, aucun historique. Stockage invalide refusé. Un échec verrouille le contrôleur courant ; échec de révocation durable non résolu après redémarrage, à qualifier avant activation.
- Choix techniques provisoires : deux compteurs saturés à 255, agrégat admissible 24 h, suppression logique avant une tentative unique, rapport perdu en cas d'échec plutôt que répété. Pas de date ni identifiant dans le corps, pas de pile d'appels. Un seul contrôleur, transport borné et appels hors UI requis. La durée d'admissibilité n'est pas une garantie de purge si Android ne lance pas la maintenance. Voir RAPPORTS-PANNE.md.
- Tests de concurrence, de version, consentement et retrait, refus de valeurs corrompues, stockage Android simulé ; contrôle statique d'absence de raccordement. Aucun changement de manifeste, branding, réseau, UI, dépendance ou permission.

## Preuves et limites
68 groupes JVM générale, suite expérimentale code 0 ; 372 assertions politique (dont saturation et concurrence), 68 stockage sur doubles Android ; confidentialité expérimentale 52, UI 102, CI statique 14, chaîne 9 et vérification 27 références actions/6 épinglées/44 paquets, branding 29 ressources. Première compilation intermédiaire du refactoring `State` a échoué sur un appel restant à `consent()` ; corrigée avant tests finaux. Le premier lancement groupé via session interactive n'a pas été supporté, suites exécutées séparément. Java 21.0.12.1, Gradle/ADB/Cargo/Rust non disponibles dans PATH. Aucun APK, aucune recette physique et aucune CI expérimentale distante. Les tests ne prouvent pas la capture de pannes ni la durabilité des préférences Android réelles. Matrice P56/M39/E10/V7 inchangée : consentement utilisateur, source de pannes, transport, rétention distante, purge et gestion du retrait en échec disque non raccordés/qualifiés. Aucun serveur contacté pour ce module.

## Suite
Contre-audit UI/UX et conformité des autres écarts locaux, puis qualification externe des sources/ancres/hébergement, H4/H5 et du service de rapports de panne. Jalon 1 ouvert, quatre jalons, version 1.9.6/35, publication verrouillée.
