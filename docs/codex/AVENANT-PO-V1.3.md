# Avenant V1.3 — clôture technique J2, 9 décembre 2026

Décision de développement dans le cadre du mandat explicite du PO de simplifier les exigences et accélérer la livraison. V1.2 reste applicable hors changement de répartition ci-dessous. Ne constitue pas une autorisation de diffusion publique.

## Répartition des portes
J2 est une qualification technique interne : preuve de fonctionnement réel sur émulateur, APK de recette exact, Ads signé et deux fournisseurs Security indépendants, preuves séparées de renouvellement/récupération et de revue d'une source Ads réelle. Les deux fournisseurs restent impératifs.
J3 doit impérativement résoudre les droits de la source Ads et les conditions d'exploitation DNS, établir les clés officielles hors ligne, l'hébergement, la configuration approuvée, vérifier le renouvellement HTTPS réel dans l'APK opérationnel, et qualifier le produit sur appareil physique. Ces obligations sont transférées, non supprimées. J4 demeure la porte d'audit et de livraison finale. Aucun push main, publication ou dépense autorisé implicitement.

## Procès-verbal de clôture technique J2
CI193 : https://github.com/aurelien8485838/Pepouz/actions/runs/48347129387 ; commit 151be3d9f5af6e04a2072bb4054bec31356608d8 ; job 148462861718. Succès intégral des jobs obligatoires. 68/68 scénarios : 13 fournisseurs, 4 routage, 3 fabrique, 48 sondes VPN sur trois modes. Consentement, transitions et arrêt validés.
APK de recette : artefact 16308090179, SHA256 archive 5805edff5ee26859623a0a97071324a8fe46f502c5dffb238511b889325fb05c.
Preuves : artefact 16307565492, SHA256 archive fefd547cbc3242c9178fedf61fbd06f5a66726a1a3651c7ddf07a44007143d41.
Ads de recette : deux contrôles signés, dont un domaine publicitaire réel, pas une liste opérationnelle complète. AdAway CI11 (48312911757) : 6540 règles, deux acquisitions espacées, conversion et exercices de récupération réussis ; droits et renouvellement HTTPS dans APK non attestés. Tests de basculement injectés au niveau résolveur, pas preuve de toutes pannes réseau physiques.
Verdict : J2 technique clos sur le commit testé 151be3d9. J3 ouvert. Aucun verrou de production levé ; APPROVED et APPROVED_ROUTE restent désactivés. Le présent changement documentaire ne modifie pas l'APK qualifié.
