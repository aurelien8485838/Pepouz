# Audit 21f153 — J2 : correction du parcours de compilation Windows

Base ZIP 21f152 : les trois SHA-256 (source, patch intermédiaire, cumulatif) correspondent. Référence distante contrôlée via connecteur en lecture seule : `codex/jalon-1-21f119`, commit `446d920c16ceae4096880e4f516350065fdab3fe`, CI 75 réussie (run 47882169566, historique). Aucun push. Dépôt Git local temporaire recréé depuis ZIP, distinct du distant.

## Correction
`scripts/build-windows.ps1` était incompatible avec le verrou de build expérimental (`-PpepouzExperimental=true` absent) et comportait un ancien parcours Release conditionné à BP_KEYSTORE alors que Gradle l'interdit pour cette candidate. Recette Windows désormais exclusivement Debug : refus préalable des variables de signature officielle, opt-in explicite, vérification stricte des dépendances Gradle, Lint, présence des quatre ABI, contrôle de contenu APK, taille strictement inférieure à 5 Mio, zipalign 16 Kio, vérification de signature et SHA-256 local. Chaque commande native de contrôle est suivie d'un test du code de sortie. Aucun assemblage Release ni copie d'APK officiel. Python 3.11+ et chemin SDK explicite (`ANDROID_HOME` ou `ANDROID_SDK_ROOT`, même si local.properties existe) requis pour retrouver les outils de recette. Ce dernier prérequis est un choix technique documenté, pas une exigence produit supplémentaire. Aucune modification du moteur, de la CI distante, des permissions, des dépendances Android ni de la politique de publication.

## Contrôles
- `python3 scripts/test-ci-checks.py` : 26/26, deux nouveaux tests statiques de la procédure Windows (verrou Debug/opt-in et présence/ordre/échec des contrôles APK).
- `python3 scripts/test-supply-chain.py` : 9/9 ; `python3 scripts/check-supply-chain.py` : conforme ; `python3 scripts/check-branding.py` : conforme.
- `git diff --check` : conforme. Python 3.13.5, OpenJDK 21.0.12.1, Linux. PowerShell, Gradle et SDK Android absents : aucune exécution native du script Windows, aucune compilation Android ni vérification d'un APK réel. La provenance des bibliothèques natives du commit exact reste à vérifier indépendamment ; présence et architecture seules ne prouvent pas cette provenance. La signature vérifiée par apksigner n'est pas une preuve d'identité du signataire officiel.
- Suites JVM et Pépouz’ Filter Lab intégrales non rejouées : code moteur et laboratoire inchangés. Aucun nouveau corpus indépendant ni qualification des fournisseurs H4/H5.

J2 ouvert, 212 exigences conservées. Aucun push, publication, dépense ou signature officielle. Priorité : recette GitHub et Windows sur le même état, puis qualification réelle des protections.
