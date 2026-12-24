> **Arbitrage ultérieur prioritaire :** [simplification du 7 décembre 2026](ARBITRAGE-PO-2026-12-07-SIMPLICITE.md). Les obligations de rapports de panne distants ci-dessous sont historiques ; les tests embarqués sont réservés aux versions de développement.

# Porte de clôture J1 — registre de décision 21f86

Statut : **NON CLOS / NON AUTORISÉ À LA DIFFUSION**. Ce registre complète, sans remplacer, les cahiers des charges, matrices et critères d'acceptation maîtres. Les preuves synthétiques sont des preuves de fonctionnement du logiciel, pas des preuves d'efficacité ni d'exploitation. Base officielle 21f73.

| Groupe contractuel | Avancement vérifiable | Preuve restant nécessaire / action |
|---|---|---|
| H1 / FL011–030, Q10, Q18 | Registre, préqualification, variation revue, outils historiques de conversion ; tests locaux | Sources réelles multiples, licences et attributions vérifiées, provenance et portée exact/suffixe/exception, couverture historique. Collecte automatisée et cycle de vie des fiches restent à compléter. |
| FL031–052, H5 | C0–C3 candidat, contradictions, PSL, exceptions et porte statistique ; recette synthétique intégrée | Corpus indépendants réels légitimes et positifs, étiquettes, groupes, représentativité et mesures ; registre de protections et arbitrage de méthode en cas de corrélations. H5 ne peut pas bloquer sur lexique seul. |
| FL053–076, Q39, Q41, Q45, A13 | Production déterministe candidate, séquences, RSA de recette, rotation et sauvegarde ; contrôle de quatre routes et de renouvellement simulé | Admission documentée, deux clés opérateur indépendantes hors ligne, approbation indépendante des DER, procédures de séquence/rotation/continuité et sauvegarde, distribution HTTPS effective avec quatre routes fixes, renouvellement mesuré sur deux réseaux indépendants, seeds signés et raccordement Android. Aucun endpoint fictif ; APPROVED reste null. |
| H4 | Candidats historiques, probe et garde de non-activation | Recette autorisée sur réseaux pertinents : fournisseur spécialisé et secours indépendant, confidentialité, fiabilité, IPv4/IPv6, latence, exceptions et dégradation. |
| Q78, A06, A07 | Politique, transport, stockage durable CrashRecovery, collecteur local et tests | Raccordement opt-in/retrait et maintenance Android, source de panne API30+, solution API26–29 ou limitation explicitement arbitrée, consentement interprocessus et retrait en cas d'erreur, serveur réel, TLS, minimisation et purge ≤30j démontrée. |
| Q91, canal APK | Politique de contrôle de métadonnées et signature existante ; GitHub Releases retenu comme orientation historique | Canal officiel réellement qualifié et version exacte signée, validation de la clé de signature APK, preuves de mise à jour ; aucune publication avant autorisation. |
| Contre-audit 212 exigences | Matrices séparées conservées, preuves candidates ajoutées, suites hôte réussies sauf suite stable héritée | Revue individuelle finale des critères J1, résolution des défauts de conception, preuve opérationnelle et décision PO. Ne pas déplacer arbitrairement un écart vers J2/J3. |

## Autorisations et éléments opérateur à regrouper

1. Autoriser la qualification de l'hébergement HTTPS statique (Cloudflare Pages candidat prioritaire), des sources réelles et les tests réseau de laboratoire explicitement bornés. Cette autorisation n'est pas une autorisation de déploiement, de signature ou de publication. Coût cible 0 €, plafond 10 €/mois seulement après accord ; tarifs non vérifiés ici.
2. Fournir/établir hors ligne les deux ancres publiques opérateur (PEM/DER et empreintes obtenues indépendamment), le registre des planchers et le protocole de conservation. Ne jamais transmettre de clé privée ici. La racine additionnelle du prototype de rotation n'est pas validée comme troisième clé officielle.
3. Choisir et autoriser la qualification de l'infrastructure distincte de rapports minimisés et la politique de rétention, arbitrer le consentement interprocessus et la limitation API26–29 si nécessaire. Le site statique ne peut pas recevoir/purger les rapports à lui seul.
4. Autoriser séparément le déploiement et la diffusion de générations réellement qualifiées sur quatre routes, après contrôle des droits/corpus/ancres ; autoriser séparément la publication APK et l'intégration GitHub lorsqu'un patch de grande étape est validé. Prévoir recette depuis deux réseaux indépendants, aucun test sur des domaines malveillants réels en production.

Aucune de ces autorisations ne suffit à elle seule à valider un critère. Toute réponse positive doit être suivie des preuves effectives. Aucun passage à J2 tant que J1 reste ouvert.
