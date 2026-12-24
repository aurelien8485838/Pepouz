# Audit 21f50 — qualification des sources et migration publicitaire conservative

Jalon 1 sur 4, J1.03/J1.05, 6 décembre 2026. Base ZIP 21f49 et sept empreintes vérifiées ; dépôt local synthétique (pas de filiation Git distante revendiquée). GitHub stable `9e0ab33e49e714443559ada06283daa04d117543`, comparaison identique, aucune écriture distante. CI historique stable ne valide pas ce delta. Version 1.9.6/35.

## Travail réalisé
- Extraction de la grammaire deny-only stricte commune au signataire et à la revue. Plafond de signature 100 000 inchangé. Diagnostic seul 200 000 max (plafond du parseur Java), 4 Mio max.
- `review-filter-candidate.py` : compare les versions par entrées et couverture suffixe à frontière de label, compte les redondances, les alertes PSL et les limites. Aucun nom de domaine affiché. Refus n'implique pas que la source soit malveillante ; succès n'implique pas approbation.
- `prepare-advertising-candidate.py` : source limitée à règles DNS simples et deny-only strict ; conserve les décisions de la grammaire prise en charge en retirant seulement les denies entièrement exemptés et descendants redondants ; refus global des exceptions partielles, syntaxes non prises en charge et sorties hors limites. Rapport sans domaine, sortie facultative unsigned et exclusive. Aucun changement de comportement Android. Test d'interopérabilité avec RuleParser / FilterIndex / SecurityDomainFeed.
- Deux suites ajoutées au workflow local existant, sans nouvelle action ni dépendance. Pas de nouvelle permission, interface, ressource ou serveur activé.

## Sources et résultats mesurés
Documentation officielle : https://github.com/AdguardTeam/AdGuardSDNSFilter (GPL-3.0, agrégation de listes) ; https://cert.pl/en/warning-list/ (usage y compris commercial, sans garantie). Vérification juridique des droits de redistribution et obligations d'attribution encore nécessaire. Téléchargements des deux sources historiques échoués avec curl code 6 (résolution hôte). Aucun corpus frais acquis. PSL local JDK, SHA-256 `16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3`, empreinte mesurée, non revue indépendamment ni qualifiée en fraîcheur.

| Corpus local | Unique | Descendants redondants | Minimum deny-only équivalent | Alertes suffixes | Porte signature |
|---|---:|---:|---:|---:|---|
| Socle publicitaire | 22 | 0 | 22 | 0 | Taille et suffixes OK, pas d'approbation |
| CERT Polska expérimental | 127749 | 21613 | 106136 | 1 | Refus taille et suffixes |

Alerte CERT : correspondance wildcard PSL à quatre labels, pas une preuve autonome de faux positif. Snapshot expérimental inchangé et expire le 13/12/2026. Ne pas re-signer en production, tronquer ni relever le plafond pour forcer l'admission. La conversion des 22 domaines locaux est compatible, mais aucune sortie écrite ni clé de production créée. AdGuard complet non testé ; modificateurs et exceptions réelles peuvent imposer un format signé plus riche ou une autre source dûment approuvée.

## Preuves
- Tests Python : 8 revue, 7 préparation dont 10 080 décisions Java synthétiques comparées ; 3 préqualification, 4 signature (OpenSSL/Java deux familles), 1 distribution, 12 hébergement simulé. Suite générale JVM et suite expérimentale code 0 sur ce lot (avant le dernier ajout de scripts hors ligne, aucune modification Java applicative ultérieure). Contrôles UI, confidentialité, CI statique, chaîne d'approvisionnement et branding réussis après les derniers ajouts. Aucun build Android, recette réelle ni nouvelle CI distante.
- Les résultats de qualification ne prouvent ni efficacité réelle ni absence de faux positifs. Aucun fournisseur, corpus renouvelé, endpoint, clé de production, hébergeur ou activation approuvés. Matrice P56/M39/E10/V7 inchangée. Quatre jalons conservés, J1 ouvert.

## Suite
Faire avancer les écarts indépendants (H5, mise à jour APK, rapports consentis et conformité UI) pendant que les blocages H1/H4 de source/transport restent explicitement ouverts. Ne pas présenter ces travaux hors ligne comme la mise en service des filtres signés. Qualification réelle des corpus, format, PSL, droits, ancres distinctes, hébergement et performances avant activation Android. Publication verrouillée.
