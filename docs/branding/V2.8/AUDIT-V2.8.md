# Pépouz’ — V2.8 : bascule vers la base 19f

Le lot 19f remplace 19e comme base candidate. Archive attendue : Pepouz-1.9.6-lot19f-projet.zip ; 384 fichiers annoncés ; SHA-256 2af116f1c8a50abda1080eb4427b07ada55e1aabd05612e303b4c83e1ef952c0 (manifeste retrouvé, octets source non disponibles). Le rapport 19f décrit quatre onglets natifs, MainTab, BrandUi.navigationButton et la conservation des vues. Ne pas écraser ces changements avec MainActivity de l'ancien distant.

## Procédure
Extraire ce pack séparément. Python 3.11+ : `py -3 .\preflight19f.py "$HOME\Downloads\Pepouz-1.9.6-lot19f-projet.zip"` ; inspection en lecture seule et sortie JSON. Ne pas exécuter preparer.py sur 19f : ses empreintes Java et ancres ciblent l'ancien code. Le contrôle 19f ne garantit ni authenticité ni compatibilité ; il sert à identifier la base à auditer. Une fois les sources accessibles, examiner les deux cartes d'état, navigation, ressources, tests UI et textes ; adapter le générateur et vérifier le diff en base isolée. Aucun patch global.

## Invariants
Nom Pépouz’, accent et apostrophe #14B8A6, six expressions V2.3 inchangées ; préserver quatre onglets, restauration, retour, composants natifs, messages techniques, moteur, permissions, package fr.pepouz.app, version 1.9.6/35, verrou de publication. Les 40 choix atelier 7 restent non confirmés ; 36 choix atelier 1 non détaillés. Aucun arbitrage implicite.

## Tests actuels
31 tests V2.6 relancés avec succès. Nouveau précontrôle : syntaxe et refus d'une archive non conforme testés. Chemin de succès sur 19f non testé faute de source. Aucune adaptation effective du Java, aucune compilation Android ni CI ni push. Les fichiers V2.6 restent inchangés.
