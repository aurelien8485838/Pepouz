# Pépouz’ — 19k1 / 8k : retours d’état du centre de tests

Base : archive 19j2, SHA-256 67ae3d6d1b4e4f81645cc7155f3c57ca4810cc123ba4148338e0fa4bcb686929 ; les trois fichiers du manifeste vérifiés. Git local synthétique 8a48d109611baff96000b13af8e5aae61b19c3b8, initialisé depuis le ZIP ; distant non revérifié, aucun push. Version 1.9.6/35.

## Audit et corrections
- Centre de tests : ancien état vide et message de démarrage pouvaient manquer de clarté. État vide, démarrage immédiat, annulation et libellé de phase centralisés dans les ressources Android. Barre et sept phases réelles inchangées ; aucune progression fictive.
- Boutons d’export : désactivés pendant les tests, la préparation ou le choix de destination, sans explication. Une ligne visible uniquement lorsque les commandes sont désactivées explique le blocage ; zone d’annonce polie pour l’accessibilité. Les prédicats et gardes d’export existants sont conservés.
- Sept nouvelles chaînes, aucune clé supprimée. Aucun changement de moteur, ressources officielles, permissions, dépendances, stockage, format technique ou publication.

## Fichiers
TestCenterActivity.java, values/strings.xml, scripts/test-ui-policy.py ; documentation ETAT, FEUILLE-DE-ROUTE, SPECIFICATION et présent audit.

## Validation
Suite JVM complète code 0 (dernière classe CyberSelfTest 42 assertions), ce qui complète la validation hôte restée incomplète en 19j2. Les 14 suites Python totalisent 240 tests, dont 80 contrôles UI statiques et 34 confidentialité. Deux nouveaux tests statiques contrôlent les sept phases et les raisons de désactivation. Contrôles branding (29 ressources verrouillées, 47 XML), supply-chain et git diff --check réussis. Pas de SDK Android, Gradle, ADB ou Cargo disponibles ; pas de compilation Android/Rust/Lint ou recette physique.

## Recette et suite
Tester l’ouverture initiale, démarrage, annulation, erreur, fin de campagne, import/export avec annulation du sélecteur, rotation, thème, grandes polices et annonces TalkBack. La ligne décrit uniquement les conditions de désactivation locales existantes ; les autres verrous partagés conservent leurs messages contextuels. Les libellés de phase techniques et les autres interfaces transversales restent à examiner (19k2). Les annonces polies et leur fréquence sont un choix d’implémentation, non encore testées physiquement. Patch global différé, publication verrouillée.
