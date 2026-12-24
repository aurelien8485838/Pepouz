# Pépouz’ Filter Lab — Cahier des charges maître V1.0

Validé par le propriétaire le 7 décembre 2026 : 30 décisions initiales, 100 exigences, feuille de route et huit arbitrages complémentaires. Développement suspendu sur instruction explicite. Référence Android 21f73, branding V2.8, 112 exigences conservées sans modification. Un incrément local 21f74 préexistant est archivé séparément, sans adoption ni nouveau développement.

## Mission et périmètre
Usine intelligente de collecte, classification, qualification, optimisation, signature et distribution des deux protections. Sous-projet indépendant dans le dépôt existant, Python standard en priorité, SQLite et outils cryptographiques existants ; nouvelle dépendance justifiée et soumise aux contraintes Android. CLI et exports TXT/CSV/JSON/ZIP. Aucun traitement lourd Android, aucune collecte de navigation, aucun MITM, aucune promesse antivirus universel. Découverte avancée progressive après la version finale, sans empêcher les quatre jalons historiques. Objectif 0 €, plafond 10 €/mois seulement après autorisation. Voir DECISIONS-VALIDEES.md, partie intégrante du contrat.

## Architecture
Registre sources → collecte sécurisée → normalisation → classification/preuves → porte qualité → production déterministe Ads/Security → signature hors ligne distincte par opérateur → vérification indépendante → distribution HTTPS statique → H1 Android. H2–H5 inchangés. Stockage SQLite proposé pour provenance et décisions, séparation des données de laboratoire et officielles. Réutiliser scripts de revue, conversion, signature, vérification et tests existants. `filter-lab/` est le répertoire proposé ; ne pas dupliquer les outils. Cloudflare Pages candidat prioritaire, non approuvé en production par ce seul contrat.

## Taxonomie
Ads : régies, serveurs de diffusion, traqueurs publicitaires, profilage, attribution marketing, mesure publicitaire, SDK, publicités intrusives, redirections et interstitiels. Security : phishing, smishing, distribution de malwares, chevaux de Troie, ransomwares, spywares, commande de botnets, fausses mises à jour, escroqueries, malvertising, exfiltration confirmée et infrastructures cybercriminelles. Double classification possible sur preuves propres à chaque famille ; exception Ads ne neutralise pas Security. Aucun diagnostic d’infection déduit d’un domaine.

## Admission et confiance
C0 inconnu : aucune action ; C1 suspect : analyse ; C2 probable : quarantaine ; C3 confirmé selon critères documentés : seul admissible après porte qualité ; R rejeté/contradictoire (état, non niveau). Source qualifiée suffisante selon catégorie et risque, sinon preuves concordantes indépendantes. Pas de score lexical ni IA seul. Recoupements non indépendants non comptés deux fois. Vérifier droits de modification et redistribution, attribution, provenance, empreinte, date, catégorie, fraîcheur et portée de chaque règle. Aucune conversion exact→suffixe présumée équivalente. Pas de troncature ni suppression silencieuse. Source indisponible : utiliser seulement preuves encore valides ; anomalie : quarantaine ; correctif signé à séquence nouvelle. Aucun retour arrière non autorisé.

## 100 exigences contractuelles
Les critères opérationnels et jalons de la matrice sont une traduction de recette proposée, et non une modification des exigences validées. Les liens Android ne signifient pas équivalence ou conformité.

### Architecture et gouvernance

- **FL001** — Nom officiel : Pépouz’ Filter Lab.
- **FL002** — Sous-projet indépendant au sein du dépôt Pépouz’.
- **FL003** — Aucun traitement lourd supplémentaire dans Android.
- **FL004** — Python et bibliothèque standard privilégiés.
- **FL005** — Compatibilité Windows et Linux.
- **FL006** — Fonctionnement local et en environnement CI.
- **FL007** — Architecture modulaire, documentée et évolutive.
- **FL008** — Réutilisation des composants déjà développés et qualifiés.
- **FL009** — Reproductibilité des productions à partir d’entrées et configurations identiques.
- **FL010** — Aucun changement contractuel ni publication sans autorisation du propriétaire.

### Gestion des sources

- **FL011** — Registre centralisé des sources.
- **FL012** — Identification du fournisseur et de la provenance.
- **FL013** — Vérification préalable des licences.
- **FL014** — Vérification explicite des droits de modification et de redistribution.
- **FL015** — Documentation des obligations d’attribution.
- **FL016** — Identification des catégories couvertes par chaque source.
- **FL017** — Collecte de plusieurs sources complémentaires qualifiées.
- **FL018** — Contrôle de fraîcheur et d’intégrité des données.
- **FL019** — Désactivation individuelle des sources.
- **FL020** — Mise en quarantaine automatique des sources anormales ou non conformes.

### Collecte et normalisation

- **FL021** — Collecte automatisable via des connexions sécurisées.
- **FL022** — Contrôle des délais, tailles et volumes téléchargés.
- **FL023** — Validation des noms de domaine et normalisation IDN.
- **FL024** — Prise en charge des listes simples de domaines.
- **FL025** — Prise en charge contrôlée du format Hosts.
- **FL026** — Prise en charge du sous-ensemble Adblock compatible DNS.
- **FL027** — Prise en charge progressive des formats CSV, JSON et autres formats structurés.
- **FL028** — Rejet explicite des règles non interprétables.
- **FL029** — Préservation de la sémantique des exceptions et des règles.
- **FL030** — Dédoublonnage et réduction uniquement si l’équivalence est démontrée.

### Classification et confiance

- **FL031** — Séparation des catégories publicitaires et cyber.
- **FL032** — Classification interne détaillée des domaines.
- **FL033** — Conservation des preuves associées aux décisions.
- **FL034** — Attribution d’un niveau de confiance documenté.
- **FL035** — Recoupement des sources réellement indépendantes.
- **FL036** — Détection des classifications contradictoires.
- **FL037** — Mise en quarantaine des cas ambigus.
- **FL038** — Interdiction du blocage sur simple suspicion lexicale.
- **FL039** — Réévaluation des domaines et de leurs classifications.
- **FL040** — Utilisation facultative de l’IA comme aide, jamais comme autorité unique.

### Qualité et faux positifs

- **FL041** — Contrôle systématique de la Public Suffix List (PSL).
- **FL042** — Registre de domaines protégés.
- **FL043** — Contrôle des infrastructures mutualisées.
- **FL044** — Gestion indépendante des exceptions publicitaires et cyber.
- **FL045** — Constitution de corpus légitimes indépendants.
- **FL046** — Constitution de corpus publicitaires et malveillants étiquetés.
- **FL047** — Mesure des faux positifs et des faux négatifs.
- **FL048** — Comparaison avec la dernière version approuvée.
- **FL049** — Blocage des productions ne satisfaisant pas les critères qualité.
- **FL050** — Correction urgente des faux positifs critiques.

### Production

- **FL051** — Production de Pépouz’ Ads.
- **FL052** — Production de Pépouz’ Security.
- **FL053** — Indépendance complète des deux familles.
- **FL054** — Conservation de la double classification lorsqu’elle est justifiée.
- **FL055** — Compatibilité avec le moteur de filtrage existant.
- **FL056** — Respect des limites de taille et de capacité qualifiées.
- **FL057** — Production déterministe et tri stable des données.
- **FL058** — Numérotation croissante des versions par famille.
- **FL059** — Dates de production, de qualification et d’expiration.
- **FL060** — Manifeste associé à chaque liste officielle.

### Sécurité et distribution

- **FL061** — Signature cryptographique obligatoire des deux listes.
- **FL062** — Deux clés privées distinctes.
- **FL063** — Conservation des clés privées hors du dépôt et du serveur de distribution.
- **FL064** — Vérification indépendante des signatures avant diffusion.
- **FL065** — Distribution HTTPS statique.
- **FL066** — Cloudflare Pages comme hébergement candidat prioritaire.
- **FL067** — Protection contre la réinstallation d’anciennes versions.
- **FL068** — Rotation et révocation sécurisées des clés.
- **FL069** — Conservation de la dernière génération valide.
- **FL070** — Procédure documentée de récupération après incident.

### Automatisation

- **FL071** — Cycle de production cyber toutes les six heures.
- **FL072** — Cycle de production publicitaire toutes les 24 heures.
- **FL073** — Production exceptionnelle pour les correctifs urgents.
- **FL074** — Surveillance des changements et anomalies des sources.
- **FL075** — Réévaluation périodique des règles.
- **FL076** — Gestion de l’expiration et de l’obsolescence.
- **FL077** — Relance contrôlée après une erreur de collecte.
- **FL078** — Journalisation technique sans données de navigation.
- **FL079** — Rapports automatiques et alertes de maintenance.
- **FL080** — Arrêt sécurisé de la chaîne de production en cas d’incident critique.

### Découverte et confidentialité

- **FL081** — Découverte progressive de domaines publicitaires.
- **FL082** — Analyse contrôlée de sites internet en laboratoire.
- **FL083** — Analyse de SDK publicitaires dans un cadre autorisé.
- **FL084** — Analyse réseau d’applications de test.
- **FL085** — Exploitation contrôlée des relations DNS et CNAME.
- **FL086** — Découverte progressive d’indicateurs cyber.
- **FL087** — Isolation des environnements de recherche.
- **FL088** — Signalements volontaires et minimisés.
- **FL089** — Interdiction de collecter l’historique de navigation des utilisateurs.
- **FL090** — Séparation stricte entre laboratoire expérimental et production officielle.

### Tests et exploitation

- **FL091** — Batterie complète de tests automatiques.
- **FL092** — Tests de non-régression des décisions de filtrage.
- **FL093** — Tests des limites mémoire, volumes et performances.
- **FL094** — Tests des erreurs réseau, corruptions et interruptions.
- **FL095** — Audit de sécurité et des dépendances.
- **FL096** — Rapports exportables en TXT, CSV et JSON, avec archive ZIP si nécessaire.
- **FL097** — Documentation complète de l’installation et de l’exploitation.
- **FL098** — Matrice de conformité avec preuves individuelles.
- **FL099** — Surveillance et maîtrise des coûts d’exploitation.
- **FL100** — Validation finale explicite par le propriétaire du projet.

## Annexes normatives
DECISIONS-VALIDEES.md, CRITERES-ACCEPTATION.md et FEUILLE-DE-ROUTE.md. Le mandat permanent définit la méthode de travail. Les référentiels Android originaux sont dans le dossier historique 21f73, intégralement conservé. En cas de conflit, demander un arbitrage explicite ; ne jamais abaisser une exigence pour déclarer un jalon terminé.
