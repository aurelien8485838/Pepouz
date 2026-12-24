# Audit 21f54 — contre-audit UI/UX du cahier des charges

6 décembre 2026. Jalon 1/4, chantier 1/5 (J1.08). Base synthétique locale 21f53 : sept SHA-256 conformes, 587 fichiers de la copie de travail identiques à l’archive, Git propre avant correction. Distant stable `9e0ab33e49e714443559ada06283daa04d117543` confirmé par comparaison ; pas de filiation distante ni d’écriture distante.

## Écarts corrigés
- `MainActivity`: retrait de la barre inférieure à deux destinations et de l’état sélectionné associé ; accès Réglages libellé avec icône officielle, Retour visible sur chaque écran secondaire. Réutilisation des boutons natifs (hauteur minimale 52 dp, largeur minimale 48 dp pour les nouveaux accès), taille adaptable, aucun geste obligatoire. Retour Android, titres des panneaux, sauvegarde de destination et invalidation des livraisons asynchrones conservés.
- Réglages : Sites autorisés direct, À propos replié (version, confidentialité, limites), Assistance et outils techniques repliée. Diagnostics, tests, exports, exclusions d’applications, commandes des couches, exceptions de sécurité, arrêt durable confirmé et mises à jour restent accessibles. Aucune duplication de commande d’exception publicitaire.
- Éditeurs publicitaires : les deux variantes exposent la portée exclusivement publicitaire ; garde de destination et restauration du brouillon privé adaptées à Réglages. Les avertissements d’exception de sécurité, l’index et le moteur ne changent pas.
- `SecurityDiagnosticActivity`: suppression de l’override du thème partagé par les deux activités ; anciennes préférences de thème ignorées, sans migration destructive. Anciennes classes de préférence et tests historiques conservés, non utilisées par les écrans. Palettes V2.8 inchangées.
- Manifeste : demande portrait pour les deux activités, sans configChanges ni désactivation des recréations ; ScrollView et disposition adaptative préexistants. Demande d’orientation et non garantie de rendu ; vérifier écrans larges, rotation imposée et multi-fenêtre. Aucun ajout de permission.

## Preuves
- Les six échecs statiques initiaux (quatre assertions et deux erreurs) portaient sur l’ancienne architecture UI explicitement remplacée. Tests adaptés aux nouvelles exigences, sans assouplissement des règles de sécurité ; un contrôle supplémentaire du rangement et de la portée des exceptions. 103 UI, 52 confidentialité, 14 CI statique, 9 supply-chain, 27 références actions/6 épinglées/44 paquets et 29 assets branding verrouillés réussis.
- `bash scripts/test.sh` (68 groupes) et `bash scripts/test-experimental-feed.sh` exit 0. Java 21.0.12.1. Gradle, ADB, Cargo et SDK Android non disponibles dans les chemins vérifiés ; pas de build, Lint, instrumentation, rendu ou recette physique. Les tests UI sont statiques et ne certifient pas TalkBack ni l’adaptation réelle.
- Matrice P59/M37/E9/V7 (Q12, Q54 et Q62 désormais présents en source ; Q69/A03 restent partiels jusqu’à qualification). Pas de revendication d’efficacité réelle, aucun changement de moteur, réseau, dépendance, clé ou branding. Version 1.9.6/35 conservée.

## Recette obligatoire (jalons 2–3)
- Installation fraîche et mise à niveau avec anciennes préférences clair/sombre : suivre le système, y compris au centre de tests ; basculer thème et agrandissement pendant édition d’exception, vérifier brouillon et retour sans enregistrement indu.
- Smartphones étroits, texte agrandi, contraste, TalkBack, clavier, orientation imposée et grands écrans : libellés complets, cibles >=48 dp, retour visible, aucune commande inaccessible ; vérifier le portrait prioritaire sans casser la disposition de secours.
- Vérifier accueil actif/partiel/pause/incident, compteur, avertissements, mise à jour disponible, accès aux sites autorisés et indépendance sécurité, réglages repliés au premier lancement, maintien des outils et consentements. Recette novice : compréhension de l’état en moins de trois secondes comme objectif, pas résultat mesuré.

Corrections source du chantier UI/UX terminées ; recette réelle ouverte. Prochain chantier 2/5 : qualification des listes signées, sources et hébergement, activation du mode signé Android et renouvellement automatique réel. H4/H5 et rapports de panne restent à raccorder et qualifier. Jalon 1 non clôturé ; quatre jalons, aucun push ni publication.
