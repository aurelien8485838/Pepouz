# J2 — présélection complémentaire, 7 décembre 2026

Revue des pages publiques ; aucune acquisition de flux, aucune autorisation de redistribution établie, aucune admission. Les URL ci-dessous désignent la documentation, jamais les sites signalés. Les décisions sont conservatrices et révisables.

| Source | Famille envisagée | Observation | Décision |
|---|---|---|---|
| PhishTank | Security/phishing | https://phishtank.org/terms.php renvoie désormais aux conditions Cisco actuelles ; la permission commerciale historique figure dans les conditions archivées. https://phishtank.org/developer_info.php indique une actualisation horaire et des limites sans clé. | Priorité d'investigation ; suspendre collecte et redistribution jusqu'à clarification des droits actuels, de la fréquence et de la conversion URL vers hôte. |
| Phishing Army | Security/phishing | https://www.phishing.army/license/ ne concède pas les droits des fournisseurs amont ; https://www.phishing.army/sources/ cite notamment CERT Polska. | Ne pas compter comme preuve indépendante de CERT ; droits amont à documenter. |
| URLhaus | Security/malware | https://urlhaus.abuse.ch/api indique que certains usages commerciaux peuvent requérir un abonnement ; les exports d'hôtes appliquent des critères de fraîcheur. | Suspendu jusqu'à clarification du droit de redistribution et du coût. |
| OpenPhish | Security/phishing | https://www.openphish.com/terms.html et https://openphish.com/phishing_feeds.html limitent les usages commerciaux sans consentement. | Suspendu ; aucune acquisition ni dépense. |
| StevenBlack Hosts | Ads/Security | https://github.com/StevenBlack/hosts/blob/master/readme.md agrège des sources de licences distinctes et mêle publicités et malwares. | Ne pas importer le fichier combiné ; examiner uniquement les sous-sources dont les droits, la provenance et la catégorie sont établis. |

## Protocole avant admission
1. Conserver les conditions actuelles et leurs empreintes ; obtenir si nécessaire une réponse écrite couvrant adaptation, distribution signée, attribution et cadence. Aucun compte ou clé créé ici.
2. Cartographier les sources amont et les groupes de dépendance ; une agrégation ne vaut pas une observation indépendante. Un corpus d'évaluation ne doit pas dériver de la liste évaluée.
3. Pour les données URL, ne pas déduire qu'un hôte entier est malveillant lorsqu'un chemin seulement est signalé. Exclure les plateformes partagées et les suffixes publics selon les garde-fous existants ; ne jamais élargir automatiquement en suffixes. Ne visiter aucune URL signalée.
4. Vérifier la fraîcheur, les retraits, les limites d'accès et le budget ; conserver les seuils statistiques et l'exigence C3 du référentiel. Aucun changement de registre actif.

Questions PhishTank à soumettre avant collecte : quelles conditions Cisco couvrent précisément les données du flux ? L'extraction, la déduplication et la redistribution d'hôtes sous forme de listes signées gratuites sont-elles autorisées ? Quelles obligations d'attribution, de retrait, de cadence, d'accès et de conservation s'appliquent ? Aucun message envoyé.
