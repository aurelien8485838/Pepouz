# Préparation du renouvellement G4 — 18 décembre 2026

Base : 8aad02706f7613599cb86a8ff75e7c0fcbb9f4d3. Aucun changement Android ni APK.

## Correctif et limites

Le renouvellement contrôlait la continuité de séquence mais acceptait une durée plus courte.
Le signataire hors ligne compare désormais l'expiration projetée au précédent manifeste authentifié avant de signer et refuse toute expiration égale ou antérieure.
Le test de renouvellement vérifie le refus d'une validité raccourcie (1 jour) et l'extension effective après signature synthétique.
Le lanceur G4 se réserve au renouvellement utile d'au moins 7 jours, en maintenant 14 jours de validité.
Il utilise une copie publique exacte de la précédente livraison, extraite de l'archive revue
`a6a13258c7cd45d2a43424244a0d865040343d1076e19b1a92eeb859e937b195`.
La précédente expiration authentifiée est 1798788048995, le 1er janvier 2027 à 08:20:48 à Paris.
Fenêtre recommandée : 26–28 décembre 2026. Si source, corpus, attribution ou nombre de domaines évoluent, aucune signature avant revue indépendante.
Export de fichiers explicitement autorisés ; jamais de collecte du répertoire des clés.
Pas de modification de la confiance ni d'intégration AdGuard non qualifiée.

## Vérifications

13 tests hors ligne livraison/renouvellement, dont 2 nouvelles régressions ; 31 tests CI statiques, branding, 9 tests supply-chain et validation supply-chain réussis.
Chargement des 4 modules principaux de l'archive G4, empreintes des trois pièces précédentes vérifiées, intégrité ZIP.
Archive publique de préparation uniquement : SHA256 `63f0ded1832f273f68c3065f92ca5b3c5e12ef25975f836f30a76369dc0918da`.
Aucune acquisition HTTPS nouvelle, signature réelle, exécution Windows ni publication testée dans ce tour. Java et SDK absents localement.
Le candidat signé CI669 reste intact ; qualification endurance 24 h, surcoût DNS, compatibilité multi-appareils et autorisation de distribution restent ouverts.
