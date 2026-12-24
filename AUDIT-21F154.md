# Audit 21f154 — J2 : déclenchement effectif de la compilation de recette

Base 21f153 : trois empreintes SHA-256 conformes. Git local reconstruit depuis le ZIP ; arbre de départ identique à l'arbre obtenu par le cumulatif précédent (10bcec38ac784484f1d3d1d631593b7a8ebfc282). Distant revérifié en lecture seule : branche codex/jalon-1-21f119, SHA 446d920c16ceae4096880e4f516350065fdab3fe, CI 75 success (47882169566). Aucun push.

## Défaut bloquant corrigé
Le déclencheur push incluait codex/jalon-2-recette mais le prédicat du job android-build ne l'incluait pas. Les jobs hôte et natifs pouvaient réussir sans production d'APK. Ajout de cette seule branche au prédicat, sans changer les deux branches historiques, les permissions ou le verrou release. Un nouveau test exige l'égalité des ensembles des branches du déclencheur et du prédicat (syntaxe actuelle explicite), interdit les clauses inattendues et les doublons de clauses. La procédure de recette exige la réussite effective du job et les artefacts du SHA exact, pas seulement la couleur globale.

## Preuves
- Avant correction, nouvelle assertion : 27 tests, un échec attendu (branche de recette manquante).
- Après correction : 27/27 ; supply-chain 9/9 ; politique source (27 références actions, six actions épinglées, 44 paquets registre) conforme ; branding V2.8 29 fichiers verrouillés conforme.
- Contrôles statiques, pas de simulation du moteur GitHub Actions. Aucun nouveau build Android, aucune recette Windows, aucune exécution Rust/Gradle ou nouvelle suite JVM/FL intégrale (moteur et laboratoire inchangés). Les droits, corpus indépendants, H4/H5 et continuité opérationnelle restent à qualifier.
- J2 ouvert. 212 exigences inchangées ; aucune permission/dépendance nouvelle, aucune signature officielle, publication ou dépense. Priorité à la recette réelle et à la qualification des protections.
