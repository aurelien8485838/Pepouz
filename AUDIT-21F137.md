# Audit 21f137 — J2 : qualification statistique H5

Base locale 21f136 : ZIP et patch SHA-256 conformes. Git temporaire reconstruit depuis le ZIP ; `git ls-remote` échoue (résolution DNS GitHub). Aucune nouvelle preuve distante. Référentiel V1.1 inchangé.

Ajout d'un analyseur hôte du TSV agrégé produit par DomainHeuristicEvaluation. Masque non nul préspécifié par le curateur ; conjonction des indices (tous les bits requis). Format strict, taille bornée, 32 masques ordonnés et totaux cohérents, deux classes obligatoires, plafond 200000 observations. Calcul TP/FP/TN/FN, précision, FPR, rappel et bornes unilatérales Clopper-Pearson 95 % via le module quality existant. Seuils Security 99,9 %, 0,01 %, 95 %. SHA-256 du rapport ; aucune sortie de noms. Le résultat ne constitue jamais une admission, même si les seuils numériques sont atteints. Préselection, provenance, indépendance, représentativité et fraîcheur à établir séparément ; aucune correction pour sélection multiple, ne pas choisir le masque après lecture du holdout. Aucun changement du moteur Android ni de la politique active. Aucun nouveau paquet externe. Test ajouté au workflow, contrôle de présence CI renforcé.

Commandes hors ligne depuis racine (corpus publics de recherche étiquetés, jamais historique utilisateur) :

```bash
bash scripts/evaluate-domain-heuristics.sh --grouped-holdout development.tsv evaluation.tsv > h5.tsv
python3 scripts/review-h5-evaluation.py h5.tsv --required-mask 2
```

Le masque 2 est uniquement un exemple de démonstration, pas un seuil validé. Le résultat agrégé ne certifie pas la qualification du corpus. Les seuils de Security sont utilisés comme repères contractuels conservateurs, non comme autorisation de blocage H5.

Contrôles réels : 6 tests analyseur, 114 assertions évaluateur Java et 40024 assertions heuristiques synthétiques ; chaîne Java/Python sur deux observations synthétiques de holdout : précision et rappel ponctuels 100 %, FPR 0 %, bornes 5 %, 5 % et 95 % respectivement (arrondies), les trois seuils échouent. 295 tests Pépouz’ Filter Lab, 23 tests contrôle CI, 9 tests supply-chain, branding et contrôle supply-chain réussis. CI nouvelle, JVM intégrale, APK et corpus indépendant réel non exécutés/obtenus. J2 ouvert. Aucun push, publication, dépense ou signature officielle.
