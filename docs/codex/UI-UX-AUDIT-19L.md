# Pépouz’ — 19l / 8l : finition rédactionnelle ciblée

Base 19k2 : SHA-256 `16e2f88d4764f202e8b3d9c233c53515a8d889c4162ce0ff92d16e6fe44f4462`, trois empreintes du manifeste vérifiées, 439 fichiers initiaux comparés octet pour octet. HEAD local synthétique `27ca40344be725c8e9dd92068f7feab9f8f1a427`. Distant non revérifié ; aucune modification distante.

## Corrections
- Sept chaînes existantes simplifiées : description sans root, mises à jour (condition réseau non facturé conservée), effacement et opération en cours, diagnostic DNS, fichier invalide et choix du fichier.
- TestCenterActivity : deux messages centralisés dans strings.xml (interruption et confirmation des conditions de comparaison). Confirmation explicite, limites d'interprétation, verrous, paramètres de formatage et formats techniques d'export conservés.
- Nouveau contrôle statique test_plain_language_keeps_safety_context : vérifie la présence des informations de sécurité, la compatibilité des imports, les paramètres de formatage et les références aux ressources.
- Aucun changement des six pictogrammes, du moteur, des permissions, des dépendances, de la version 1.9.6/35 ou des mécanismes de confidentialité. Le mot DNS reste employé pour éviter de présenter le filtrage comme un antivirus ou un blocage de toutes les publicités.

## Validation
14 suites Python, 243 tests dont 83 UI et 34 confidentialité, code 0 ; contrôle branding (29 fichiers verrouillés, 47 XML), supply-chain et suite JVM complète code 0. Contrôle XML, maintien des clés et formats des chaînes existantes, git diff --check et comparaison de l'archive. Les tests JVM ne compilent pas les activités Android. Aucun SDK/Gradle/ADB/Cargo trouvé ; compilation Android/Rust/Lint et recette physique non exécutées. Le contrôle rédactionnel est ciblé, pas une preuve d'exhaustivité de tous les messages dynamiques. Des détails techniques restent volontairement dans les rapports et diagnostics. Contrôler les textes à l'écran avec grande police, annulation et rotation. Les 40 choix de l'atelier 7 restent non explicitement confirmés.

Prochain : 8m, animations et micro-interactions, avec contrôle des états et du cycle de vie ; relecture résiduelle en 8o/20. Patch global différé. Publication verrouillée.
