# Pépouz’ Filter Lab — clôture opérationnelle ciblée (21 décembre 2026)

## État de départ constaté
- CI72, commit 692bc4efa36ca25b2c6096d5ec8b5d2fd0c9f262 : qualification Linux et Windows réussie. Main 1395bbf9fc8da530a356b41537a88dccf96be153 : cycle planifié n°12 (50753802433) réussi, mémoire distante chiffrée et ancre indépendante vérifiées, qualification Ads G3 et suivi Security en lecture seule.
- Archive publique cycle 12 SHA256 19634a9eeb68a834d797a89e1b424bc07dc0925b9c3bf77812881b16a31a9610. G3 : 6538 domaines, signature et notices vérifiées. Fenêtre G4 : 25 décembre 2026 08:20:48 Paris ; expiration G3 : 1 janvier 2027 08:20:48 Paris. Renouvellement à corpus identique uniquement ; aucune extension non revue.
- CERT : 130913 domaines, réconciliation texte/historique sans écart. Date du dernier événement déclarée par la source, distincte de la publication du fichier et de la revalidation d'un domaine. Les sources Security de recherche ne sont pas admises. Deux résolveurs Security indépendants restent obligatoires pour Pépouz ; la liste Security locale reste facultative selon V1.3.
- Les ajouts AdGuard, PhishDestroy et heuristiques demeurent en revue de droits/provenance/qualité. L'objectif de sortie ne justifie pas leur promotion automatique.

## Correctif et régressions
Le rapport historique CERT comporte désormais son horloge propre (UTC) utilisée par le calcul des 24 dernières heures. Le comparateur refuse les chronologies incohérentes, compteurs impossibles, horloges futures ou décalage d'acquisition supérieur à 15 minutes. Il signale les reculs d'événement et l'absence d'événement récent, sans assimiler absence d'activité à invalidité des domaines. Les anciens rapports sans horloge d'acquisition permettent la comparaison d'ordre, mais pas le calcul de l'âge exact ; une alerte explicite est conservée. Le contrôle CLOCK_UNKNOWN de la publication du fichier reste indépendant. 13 tests comparateur et 4 tests producteur réussis localement (dépendances producteur issues du snapshot de travail antérieur) ; relecture de deux archives observées sans admission. CI du SHA exact à constater.

## Porte finale du laboratoire — ordre de réalisation
1. Constater la CI Linux/Windows du correctif. Maintenir cadence et mémoire privée existantes, sans changement de droits ni secret.
2. Préparer en lecture seule G4 à l'approche de la fenêtre : acquisition fraîche, preuve de continuité, droits/attribution, maintien des témoins, état de G3. Ne pas signer en avance ou après expiration.
3. Après ouverture, signature officielle locale sous contrôle opérateur, signature et pin indépendants ; promotion et relecture HTTPS seulement après autorisation explicite. En cas d'incertitude après une tentative d'écriture, observation et reprise selon journal, jamais répétition automatique aveugle.
4. Autonomie de production : la délégation est qualifiée en simulation, mais ni l'ancre de délégation ni la clé de renouvellement ni le transport de publication ne sont activés en production. La clé racine reste hors ligne. Une décision distincte sur une délégation bornée et un accès de publication dédié est nécessaire ; ne pas promettre un renouvellement signé autonome tant que ce choix et sa recette réelle manquent.
5. Pour reprendre Pépouz : transmettre seulement les résultats Pépouz’ Filter Lab qualifiés ; la recette de téléchargement/activation Android, la compatibilité des ancres et le test 24 h restent du ressort de l'application. L'élargissement expérimental des corpus est différé et ne bloque pas la sortie de base (V1.2/V1.3). Aucun changement Android dans ce lot.

Aucune clé officielle lue, publication effectuée, fusion main, dépense ou accès à la mémoire privée par ce changement.
