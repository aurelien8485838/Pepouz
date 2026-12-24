# Pépouz’ — audit de consolidation V2.5

Candidat de raccordement, non compilé. Aucun changement artistique ni modification du dépôt.

## Référentiel actif
- V2.5 remplace V2.4 pour le générateur et son overlay. Ne pas fusionner à l'aveugle avec les anciens dossiers Android du pack V2.0 : ils contiennent des expressions antérieures.
- Les six SVG de preview/svg et les six VectorDrawable de overlay sont les références opérationnelles issues de V2.3. La planche preview/reference-validee.png est la référence artistique, pas une ressource d'exécution. L'icône de lancement demeure stable.
- Nom commercial exact : Pépouz’ (apostrophe ASCII dans le texte). Accent aigu et apostrophe vectoriels #14B8A6 ; bleu nuit #0B2545 sur fond clair, blanc sur fond sombre. Slogan : Naviguez l’esprit tranquille.
- Actif : sourire turquoise. Vigilance : regard attentif orange. Incident : regard préoccupé rouge. Désactivé : yeux fermés gris. Initialisation : regard neutre bleu. Indéterminé : regard interrogatif gris. Seul ACTIVE sourit ; UNKNOWN est une réserve graphique et non un nouvel état du moteur.
- La charte PDF V1.7 et les prototypes historiques sont à lire avec cet addendum prioritaire pour les expressions. Ils ne sont pas régénérés dans ce lot.

## Contrôles effectivement réalisés
16 tests précédents + 6 nouveaux tests unittest réussis en mode normal et optimisé. 16 couples de contraste calculés sur les XML effectifs, tous >= 4,5:1 ; minimum 4,88:1 arrondi. Vérification des dimensions et décodage de 10 PNG de lanceur, structure des quatre XML adaptatifs, parsing des XML, identité des deux signes sur les deux logotypes, correspondance exacte des neuf états, empreintes SHA-256 de toutes les ressources overlay et preview. Le manifeste contrôle les régressions accidentelles, pas l'authenticité. Pillow est requis pour les tests PNG, pas pour l'application ni le générateur.

## Portes restantes
1. Figer HEAD et récupérer le dernier arbre consolidé ; lire AGENTS.md, ETAT.md et feuille de route. Rapprocher l'intégralité des décisions UI/UX. Ne pas écraser les travaux non poussés.
2. Exécuter le générateur sur une copie propre, destination externe. Examiner chaque remplacement, occurrences de Pépouz’ visibles (ne pas renommer les identifiants techniques), références obsolètes, ressources de toutes variantes et thèmes API26/27. Appliquer uniquement dans un arbre de travail de validation. Contrôler diff et invariants VPN, Rust/JNI, permissions, identifiant, version, verrou de publication. Les ressources et contrôles historiques encore utilisés restent nécessaires.
3. Exécuter scripts/test.sh, test-ci-checks.py, check-branding.py (sans -O), test-supply-chain.py, check-supply-chain.py. Compiler et lancer Lint/AAPT2, contrôler les quatre ABI, signature, alignement, empreinte et poids. Aucune nouvelle dépendance Android.
4. Recette Android : les neuf états, changement de thème, rotation, reprise, tailles de texte 100/200 %, TalkBack, masques d'icône, retour arrière, exceptions, rapports, diagnostics, consentements et mises à jour. Vérifier que les libellés DNS ne promettent pas une protection complète et que les événements bloqués ne sont pas confondus avec un incident.
5. Vérifier les prototypes et supports commerciaux par rapport aux fonctionnalités réellement livrées. Distribution APK autonome ; Google Play facultatif. Ne publier qu'après autorisation explicite.

Aucun test sur l'arbre Android complet, aucune compilation, aucun push. Les contrôles statiques ne remplacent ni AAPT2 ni une recette physique. Le générateur reste celui de V2.4, avec ses limites documentées. V2.5 n'est pas la version de l'APK.
