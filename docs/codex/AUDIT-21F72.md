# Audit 21f72 — H5, séparation des corpus
Base : archive 21f71, commit local de comparaison uniquement, sans lien avec le SHA distant. J1 chantier 5/5 ouvert.

L'évaluateur hôte acceptait un corpus unique étiqueté sans vérifier son recouvrement avec un corpus de développement. Nouveau mode `bash scripts/evaluate-domain-heuristics.sh --holdout DEVELOPMENT EVALUATION` : exige les deux classes dans chaque fichier, refuse les doublons canoniques et les recouvrements exacts ou ancêtre/descendant entre fichiers. Les domaines frères et opérateurs communs nécessitent encore un regroupement indépendant par provenance ; absence de recouvrement ne prouve pas l'indépendance statistique. Aucun seuil bloquant retenu. Aucun nom exporté dans les résultats. Aucun changement de code Android.

Tests hôte Java 17 : 99 assertions évaluateur (6 nouvelles), 40024 assertions heuristiques synthétiques. Branding statique réussi (29 fichiers verrouillés). Pas de campagne générale, CI distante ou build Android. Aucun push ni publication. Les statuts contractuels restent inchangés. Corpus étiquetés indépendants et représentatifs toujours nécessaires ; les listes de réputation existantes ne sont pas une vérité terrain.

Les deux campagnes H4 fournies par le PO sont des preuves externes limitées, sans activation : Cloudflare protecteur 12/12, DNS4EU 0/12 selon analyse précédente. Les essais ne prouvent pas la couverture générale. Le secours et les exceptions restent à qualifier.
