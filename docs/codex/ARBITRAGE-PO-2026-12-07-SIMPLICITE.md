# Arbitrage PO — simplicité et diagnostics (7 décembre 2026)

Instruction explicite : « Tu peux supprimer tout ce qui est inutile dans l'application. Pas d'envoi de rapports de panne automatiques. Pas de fonctionnalités inutiles et superflues. Conserve simplement une batterie de tests dans l' application en vue de parfaire et corriger le développement (cette batterie de tests sera supprimée pour la version finale). »

Cet arbitrage prévaut sur Q78, A06, A07, Q89 et Q90 dans leur portée contradictoire. Les identifiants et les matrices historiques sont conservés. Q78/A06 : absence de collecte et d'envoi automatiques de rapports de panne. A07 : sans objet pour ce service supprimé. Q89/Q90 : tests embarqués et export volontaire pour la recette uniquement ; retrait de la batterie de l'APK final, conservation des suites hors APK et CI. Aucun serveur de rapports de panne à qualifier. Les diagnostics locaux, agrégés et volontaires, ne doivent pas devenir une télémétrie. Les protections H1–H5, actualisation, signature, exceptions, autonomie, confidentialité et objectifs de performances restent inchangés.

Critères : aucune classe de collecte/transport de panne dans les sources APK, aucun raccordement au job périodique, aucun endpoint de rapport ; tests de confidentialité et compilation/inspection de l'APK exact à effectuer. Le retrait des tests embarqués sera vérifié lors de la préparation finale ; ne pas retirer maintenant l'outil de recette.

J1 reste ouvert : qualification réelle des sources, corpus, H4/H5, listes signées et distribution, canal APK et contre-audit. Aucun push ni déploiement autorisé.
