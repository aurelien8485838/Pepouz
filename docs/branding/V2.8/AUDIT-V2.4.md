# Pépouz’ — audit V2.4
Base : archive raccordement V2.3. Les ressources graphiques sont inchangées.

## Correctifs
- Les ancres Java et XML textuelles ne dépendent plus d'assertions désactivables avec Python -O.
- Précontrôle conservateur des identifiants Android (type, nom, qualificateur), y compris doublons entre fichiers values, extensions différentes, variantes non prévues et source sets sous app/src.
- Rejet des chemins relatifs sortants, liens symboliques sur chemins candidats et destination dans le dépôt ou ancêtre du dépôt.
- Vérification Git avec fichiers non suivis, puis nouveau contrôle du HEAD et de la propreté avant écriture externe.

## Validation
16 tests unitaires réussis en mode normal et optimisé (4 historiques et 12 nouveaux). Aucun test sur arbre Android complet. Aucun push, aucune compilation Android. Le contrôle conservateur peut refuser des variantes Android légitimes : revue nécessaire, ne pas contourner. Il ne couvre pas les source sets personnalisés hors app/src, les ressources générées, bibliothèques, alias implicites ou l'intégralité des règles AAPT2. Les remplacements explicites d'icônes et palettes restent à examiner via inventaire. Pas de garantie d'atomicité du dossier de sortie ni de protection contre modification concurrente après le dernier contrôle. Les assertions du script historique Android restent inchangées et doivent être exécutées sans -O. Le code Java de référence n'a pas été modifié dans le dépôt. La conformité exhaustive aux ateliers reste ouverte.
