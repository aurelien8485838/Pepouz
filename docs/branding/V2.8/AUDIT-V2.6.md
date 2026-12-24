# Pépouz’ — V2.6 : porte de pré-intégration

Base : archive V2.5. Tous ses fichiers sont conservés sans changement. Les six expressions approuvées, l'accent et l'apostrophe turquoise #14B8A6 restent la référence. Aucun changement de version APK.

## Procédure PowerShell (dossier extrait)
1. Sur le dépôt local, lire AGENTS.md, docs/codex/ETAT.md et FEUILLE-DE-ROUTE.md. Vérifier la branche et le HEAD (`git status`, `git rev-parse HEAD`, `git fetch origin` puis comparer au distant). Ne pas écraser les travaux locaux. Rapprocher les décisions UI/UX complètes.
2. Dans le dossier du pack : `py -3 -m unittest discover -v` (Pillow nécessaire), puis `py -3 -O -m unittest discover -v`.
3. `py -3 .\preparer.py "$HOME\Pepouz-reprise" "$HOME\Pepouz-candidate-V2.6"`
4. `py -3 .\verifier.py "$HOME\Pepouz-reprise" "$HOME\Pepouz-candidate-V2.6"`
5. Examiner l'inventaire et les différences de chaque fichier. Le vérificateur est en lecture seule et ne constitue pas une autorisation d'appliquer. Si divergence Java, réauditer plutôt que contourner les empreintes. Créer une base de validation isolée uniquement après revue. Aucun push ni patch global à ce stade.

## Portes de recette bloquantes
- Diff limité au branding ; préserver HomeUiState, moteur DNS/VPN, Rust/JNI, identifiant, version, permissions, dépendances, verrou de publication. Contrôler ressources historiques et variantes.
- Exécuter scripts/test.sh, scripts/test-ci-checks.py, scripts/check-branding.py (sans -O), scripts/test-supply-chain.py et scripts/check-supply-chain.py selon AGENTS. Puis build, Lint, fusion AAPT2, quatre ABI, signature, alignement, SHA-256 et poids APK. Consigner le commit exact.
- Sur appareil : ACTIVE souriant ; PAUSED gris au repos ; STARTING, RECONNECTING, TRANSITION bleus neutres ; DEGRADED, DNS_OUTAGE, DNS_OUTAGE_UDP_ONLY orange ; INCIDENT rouge. UNKNOWN réservé, pas de nouvel état moteur. Contrôler libellés, commandes, transitions, retour arrière, reprise, rotation, thème, tailles 100/200 %, TalkBack, masques du lanceur. Tester exceptions, diagnostics et export, consentement et mise à jour. Pas de promesse de protection totale. Mesurer performances et autonomie selon protocole du dépôt.
- Publication uniquement après validation explicite. APK autonome, sans compte ni télémétrie ; Google Play facultatif.

## Résultats de cette passe
31 tests réussis en mode normal et 31 en mode optimisé : 22 historiques et 9 nouveaux tests sur dépôts Git temporaires synthétiques (succès, altération, fichier supplémentaire/manquant, HEAD, arbre sale, doublon, sortie de chemin, périmètre interdit). Le vérificateur compare les empreintes avant/après, contrôle l'ensemble des fichiers de l'overlay et le HEAD. Il ne prouve pas l'authenticité d'un inventaire modifié conjointement avec les fichiers, ni la sécurité d'une application ultérieure ou l'absence de concurrence sur le dossier candidat. Refaire le contrôle avant toute application. Pas de compilation ni exécution du générateur sur la vraie base consolidée. Pas de vérification distante nouvelle dans cette passe ; aucune modification GitHub. Les décisions UI/UX complètes restent indisponibles ici. La charte historique reste complétée par l'addendum V2.5.
