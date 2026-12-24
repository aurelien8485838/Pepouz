# Pépouz’ 1.9.3/32 — migration du dépôt

Base distante vérifiée : 28b8189bd4595455469791a074f9dbe73b29668c, branche codex/audit-licences-1.9.2, CI 47193928719 réussie (8 jobs actifs, release ignorée, 44 entrées Rust et zéro lacune documentaire). Les dix fichiers préexistants modifiés ont des blobs identiques au distant. ZIP reconstruit depuis le ZIP licences-validation ; divergence historique du PDF de charte non corrigée, sans incidence sur le patch.

## Correction
- API GitHub et URL canonique des releases migrées vers aurelien8485838/Pepouz. Métadonnées strictes, SHA-256, certificat, package, version et taille restent obligatoires ; pas de deuxième origine acceptée. Net et sa politique de redirections sont inchangés.
- Nom technique Pepouz.apk, fr.pepouz.app, URI interne, ressources V2, moteur, permissions et dépendances inchangés. Version 1.9.3/32. Branche ajoutée au déclencheur push ; verrou release conservé.
- Documentation active actualisée ; références historiques conservées.
- Anciennes versions : leur politique peut rejeter les nouvelles URLs. Une installation manuelle avec le même certificat peut être nécessaire ; ne pas désinstaller sans sauvegarde. Aucun test de mise à jour officielle signé réalisé.

## Vérifications locales
- scripts/test.sh : toutes suites Java réussies, 351193 assertions (+6), UpdatePolicyTest 10081.
- 133 tests Python (+1 contrat API et URL canonique), contrôles branding et supply-chain réussis.
- Test Java : URL canonique littérale, rejet ancien dépôt, casse différente, autre propriétaire, domaine imitateur, chemin encodé et variantes historiques.
- Git diff --check, application du patch sur base locale propre et intégrité ZIP.

## Limites
SDK Android, NDK, Gradle et Cargo non disponibles localement. CI 1.9.3, APK, recette physique, vérification cryptographique Maven, examen juridique des licences, audit exhaustif et politique de récupération VPN restent ouverts. Aucune publication, fusion ou modification distante. Future protection anti-menaces conservée dans la feuille de route.
