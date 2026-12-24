# 21f118 — consolidation de la chaîne publicitaire exacte, porte J1 ouverte

Base candidate 21f117 : SHA-256 source et patch conformes. Réserve historique 21f110 maintenue. Aucun changement Android, dépendance, permission ou service. La sélection CSV publicitaire `domain,category,scope` admet exclusivement `exact` ; la sélection historique à deux colonnes conserve son comportement. Le hash de sélection engage explicitement la portée. Le plan refuse les suffixes dans une sélection scoped et reconstitue le hash lors de la requalification de la preuve. Le parseur Python commun conserve les portées et est réutilisé pour qualité, vérification cryptographique et contrôle PSL préalable à la signature. Aucun assouplissement des droits, C3, statistiques ou autorisations. Le nouveau test RSA utilise des clés temporaires, un corpus et une qualification simulés ; aucune preuve opérationnelle.

## Résultats locaux
- `python3 -m unittest discover -s filter-lab/tests`: 279 tests, code 0.
- `bash scripts/test.sh`: code 0, suite historique complète.
- `python3 scripts/{test-ci-checks,check-branding,test-supply-chain,check-supply-chain,test-qualify-security-feed,test-sign-security-feed,test-verify-security-distribution,test-experimental-privacy,test-ui-policy}.py` exécutés séparément : code 0 chacun.
- Rapport de preuve brut séparé ; aucune compilation Android (Gradle/SDK non disponibles), aucun nouveau test réseau, aucun contrôle distant dans cette intervention.

## Porte contractuelle
1. Droits, sources indépendantes C3 et corpus indépendants Ads/Security : non qualifiés. Les sources historiques et les tests synthétiques ne démontrent pas les seuils contractuels.
2. H4 : secours indépendant non qualifié ; H5 : corpus indépendant non qualifié. Aucun déblocage par défaut.
3. Signature officielle hors ligne, ancres approuvées, quatre routes HTTPS, deux réseaux et canal APK : non réalisés ; requièrent preuves et autorisations distinctes. Ne jamais transmettre de clés privées.
4. Rapports de panne automatiques : supprimés suivant arbitrage PO du 7 décembre, serveur sans objet. Tests embarqués conservés pour recette.
5. Matrices individuelles : statuts historiques conservés, nouvelles preuves partielles attribuées uniquement aux exigences concernées. J1 non clos. Aucun push, déploiement, publication, dépense ou signature officielle.
