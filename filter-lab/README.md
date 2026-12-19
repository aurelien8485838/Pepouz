# Pépouz’ Filter Lab — première porte locale
Python 3.11+ ; aucune nouvelle dépendance. Depuis la racine :
`python3 filter-lab/stage.py metadata.json candidate.txt --psl reference.dat --psl-sha256 EMPREINTE`
Métadonnées JSON strictes : source_id, family (advertising/security), origin, license, evidence_ref, sha256 (du candidat converti), semantics (deny-suffix). Les valeurs sont déclaratives, jamais une preuve juridique ou sémantique. Les règles exactes ne sont pas converties ici. Code 0 = contrôle technique seulement ; 1 = suffixe/plafond refusé ; 2 = entrée invalide. Aucun réseau, signature, publication ni modification Android. Tests : `python3 -m unittest discover -s filter-lab/tests -v`.

## Registre local 21f75 (candidat, sans admission)

Le registre SQLite stocke uniquement les métadonnées des sources de laboratoire, leur état, les événements et les rapports techniques (pas de corps de listes, ni de données de navigation). Utiliser un fichier de base privé hors dépôt, conserver séparément les documents de droits et les candidats, et sauvegarder le registre hors exécution. Le fichier SQLite n'est pas une preuve inviolable : l'accès au poste opérateur et aux documents doit être maîtrisé. Une empreinte confirme les octets, pas l'authenticité juridique.

Exemple de configuration **strictement fictive** (remplacer les dates, empreintes et justificatifs par des éléments vérifiés ; `example.invalid` n'est pas un service) :

```json
{
  "source_id": "fixture-ads", "family": "advertising",
  "provider": "Fixture", "origin": "https://example.invalid/list",
  "license": "fixture", "categories": ["ad-network"],
  "independence_group": "fixture-group", "attribution": "fixture uniquement",
  "max_age_hours": 24, "semantics": "deny-suffix",
  "rights": {
    "status": "unreviewed", "modification": false, "redistribution": false,
    "evidence_ref": "document opérateur conservé hors dépôt",
    "evidence_sha256": "EMPREINTE_SHA256_64_CARACTERES",
    "reviewed_at": "2026-12-07T08:00:00Z", "expires_at": "2026-12-08T08:00:00Z"
  }
}
```

```bash
python3 filter-lab/registry.py --db /chemin/prive/registry.sqlite register config.json --rights-evidence droits.txt
python3 filter-lab/registry.py --db /chemin/prive/registry.sqlite observe fixture-ads candidate.txt --candidate-sha256 EMPREINTE_CANDIDAT --psl reference.dat --psl-sha256 EMPREINTE_PSL --collected-at 2026-12-07T08:00:00Z
python3 filter-lab/registry.py --db /chemin/prive/registry.sqlite export
python3 filter-lab/registry.py --db /chemin/prive/registry.sqlite disable fixture-ads
```

Codes : 0 = opération réussie ou préqualification technique ; 1 = observation en quarantaine ; 2 = opération refusée. Dates UTC explicites. Le statut `declared_compatible` est une déclaration opérateur, non une validation de licence par le logiciel. La preuve fournie lors de l'inscription est vérifiée par empreinte et bornée à 4 Mio ; le document doit rester conservé par l'opérateur. Une source n'est inscrite qu'une fois et la désactivation est définitive dans cette version : révision de fiche et réactivation contrôlées restent à développer. Une double classification nécessite des identifiants distincts et le même groupe de provenance lorsque pertinent ; aucun recoupement indépendant n'est encore démontré.

La fraîcheur ici est celle du candidat (horodatage déclaré, âge maximal configuré de 1 à 720 heures), distincte des échéances contractuelles des preuves de classification par règle. Toute variation d'octets par rapport au premier candidat préqualifié est placée en quarantaine : politique locale conservatrice provisoire, sans seuil statistique contractuel inventé. Pas de levée automatique de quarantaine, ni de renouvellement de la référence. Le registre ne convertit pas les règles exactes en suffixes. Même un rapport `prequalified` ne confère ni C3 ni autorisation de signature ou de publication. Les analyses de variation sémantique, révisions, corpus, qualification des droits réels et intégration à la chaîne officielle restent ouvertes.

## Preuves et confiance provisoire 21f76

`confidence.py` ajoute deux tables au registre SQLite v1 sans modifier les anciennes tables. Le registre historique reste utilisable ; son export n'inclut pas les deux nouvelles tables. Conserver la base SQLite complète (sauvegarde hors exécution), les documents et les corps observés séparément. Ces données ne doivent contenir que des indicateurs de laboratoire, jamais de navigation utilisateur. La base locale et les attestations ne sont pas infalsifiables.

1. Inscrire et observer une source avec le registre. Relever le `seq` de l'observation dans `registry.py export`.
2. Préparer un sous-ensemble de domaines ASCII, un par ligne, présents **exactement** dans le candidat observé, sans élargissement de portée. Les IDN doivent déjà être convertis explicitement en ASCII ; aucune normalisation Unicode implicite.
3. Constituer un document de revue par opérateur décrivant droits réels, portée de la règle et chaîne de provenance (y compris les sources amont et copies). Fournir sa véritable empreinte SHA-256 et un JSON de revue :

```json
{
  "reviewer": "operateur local",
  "reference": "document de revue prive",
  "sha256": "EMPREINTE_SHA256_64_CARACTERES",
  "rights_checked": false,
  "scope_checked": false,
  "lineage_checked": false,
  "lineage_group": "groupe-amont"
}
```

Les booléens ne doivent devenir vrais qu'après vérification documentée. Le programme contrôle les octets, pas la vérité du document. Exemples CLI (valeurs fictives, aucune publication) :

```bash
python3 filter-lab/confidence.py --db registry.sqlite record 2 candidate.txt phishing sous-ensemble.txt review.json document.txt
python3 filter-lab/confidence.py --db registry.sqlite assess bad.test security phishing
python3 filter-lab/confidence.py --db registry.sqlite conflict bad.test security "Contradiction de portee" EMPREINTE_SHA256 document-contradiction.txt
```

`record` est atomique par lot, avec bornes de la liste d'origine ; candidat et document revérifiés par SHA-256. Une collecte plus récente ne renouvelle pas une preuve antérieure : seul le dernier constat de la source est éligible et une même pièce de revue ne peut être réutilisée sur une autre observation de cette source. Ceci reste conservateur et les dates de collecte sont déclarées. Réévaluer avec `assess` (UTC courant, état courant, pas un moteur de reconstitution historique).

C0 = aucune preuve source utilisable ; C1 = analyse (preuve non entièrement revue, périmée par catégorie ou politique manquante) ; C2 = preuve revue et fraîche sans corroboration suffisante ; C3 = **candidat provisoire** si deux preuves revues et fraîches diffèrent sur source, fournisseur, hôte, groupe déclaré, groupe amont attesté, empreinte brute et ensemble normalisé du candidat et pièce de revue. Un document identique, une liste réordonnée ou une source désactivée ne fournit pas une seconde preuve. Cette méthode volontairement conservatrice n'atteste pas l'indépendance réelle, et peut refuser des sources indépendantes donnant les mêmes résultats. Une source unique ne suffit pas dans cette implémentation initiale ; l'option contractuelle d'une source qualifiée unique reste à traiter par politique documentée. R = contradiction : quarantaine persistante, y compris relations parent/enfant dans la même famille. Une contradiction Ads ne contamine pas Security. Aucun effacement de contradiction, ni réactivation de source, automatique ou manuel dans cet incrément ; résolution contrôlée ultérieure indispensable.

Échéances (âge depuis collecte déclarée, frontière exclusive) : phishing, smishing, distribution malware (`malware`) et botnet 24 h ; scam et fake-update 48 h ; ad-network, ad-tracking et sdk 30 jours. Les autres catégories n'ont pas de politique présumée ; C3 impossible. La fraîcheur du candidat et des droits s'ajoute à celle de la catégorie. Réattribution ou compromission : enregistrer immédiatement une contradiction (pas de détection autonome). Ces choix d'implémentation provisoires ne modifient pas le contrat.

Le JSON de décision détaille les preuves, dates, catégories, références et contradictions. Même C3 renvoie `admissible: false`, `approval: not_granted`, `publication: forbidden`. Il manque la validation indépendante des documents, le registre d'exceptions/protections complet, le contrôle qualité statistique, les exports globaux et l'intégration à la production. Aucun document synthétique n'est une preuve réelle. Codes CLI : 0 = opération locale exécutée (y compris résultat R/C0), 2 = entrée/opération refusée.

## Porte qualité statistique 21f77 (candidate)

`quality.py` compare un corps deny-suffix à deux corpus CSV distincts, colonnes `domain,label,operator_group,source_group,category,observed_at,critical` dans cet ordre. Étiquettes `positive`/`negative`, catégorie de la famille ou `legitimate`, UTC, critique `0`/`1` (négatif seulement). Groupes opérateur et source amont à documenter, jamais inventer. Les entrées sont des indicateurs de laboratoire, jamais des journaux de navigation. Politique JSON : `protected` et `shared` (tableaux de domaines), `exceptions` (objet `advertising` et `security`, tableaux distincts), `independence_attested`, `representativeness_attested`, `initial_candidate` (booléens), `review_reference` (référence de revue). Les attestations ne valent pas preuve indépendante ; `initial_candidate` ne doit être vrai qu'en absence de version approuvée. Le programme ne vérifie pas lui-même l'authenticité de cette déclaration.

CLI : `python3 filter-lab/quality.py advertising --candidate ads.txt --candidate-sha256 HASH --validation validation.csv --validation-sha256 HASH --development development.csv --development-sha256 HASH --policy policy.json --policy-sha256 HASH --psl psl.dat --psl-sha256 HASH` ; ajouter `--previous` et `--previous-sha256` pour comparaison. Codes 0 = seuils candidats satisfaits, 1 = refus qualité, 2 = entrée invalide. Toujours `admissible: false`, `publication: forbidden`. Les exceptions sont des veto de production de la famille concernée, pas des règles allow ajoutées au format deny-only. Les domaines protégés sont traités conservativement dans les deux sens ; les racines mutualisées et leurs ancêtres sont refusés, les locataires individuels doivent encore être qualifiés.

Bornes exactes binomiales unilatérales 95 % par inversion numérique, direction prudente (FPR supérieure, précision/rappel inférieures), pas de borne si dénominateur nul, groupes répétés ou recouvrement entre corpus. La granularité de groupe est conservatrice et n'atteste pas l'indépendance réelle ; aucune méthode statistique groupée n'est encore intégrée. Les seuils restent provisoirement appliqués aux bornes conformément à la proposition prudente du contrat. Aucune généralisation au trafic réel ; pas de preuve de représentativité par simple booléen. La politique et les corpus réels, la correction urgente signée, l'intégration à l'admission et l'évaluation de performance à pleine charge restent ouverts.

## Production candidate 21f78
`production.py` accepte une sélection CSV `domain,category`, les corpus et la politique de quality.py, le PSL et les SHA-256 de chaque entrée. `--db` ouvre le registre en lecture seule, `--output` doit être un fichier inexistant. La qualification est recalculée sur un snapshot cohérent ; un seul refus C3 ou qualité empêche l'export du corps. Le ZIP contient toujours le manifeste candidat et les rapports ; uniquement en cas de réussite candidate, `candidate.txt`. Les empreintes lient les octets et rapports, sans authentifier leur contenu. Tri stable et déduplication exacte, aucun élargissement de suffixe. Codes 0 candidat prêt pour revue, 1 refus, 2 entrée invalide. Jamais prêt pour signature officielle. Les dates, séquences, signature et qualification réelle restent ouvertes. Reproductibilité pour état, politique, corpus et instant identiques ; CLI utilise l'heure UTC courante. Ne pas publier les rapports privés.

### 21f79 — répétition de préparation
`python filter-lab/signing_plan.py --help` : contrôle d’un ZIP candidat et réservation SQLite de répétition avec plancher fourni, dates UTC et empreinte canonique historique. Utiliser une base dédiée non officielle ; ne jamais utiliser les séquences pour une diffusion. Aucun secret, signature, admission ou publication.

21f80 : `signing_plan.py` exige `--registry` (registre courant en lecture seule, distinct de `--db` pour les séquences de répétition). Toute nouvelle contradiction, désactivation, expiration des droits ou changement de paire impose un refus avant réservation.

### 21f82 — conservation locale en répétition
`recovery.py` fournit `connect`, `retain` et `recover`. Les deux familles sont conservées dans une transaction SQLite FULL ; les octets signés sont revérifiés via le vérificateur historique, avec PSL, empreintes des clés et corps revus indépendamment fournis par l'appelant. Le plancher externe est exclusif à l'écriture et inclusif à la lecture. Aucun retour automatique à une ancienne génération, aucun export ni publication. En cas d'échec de remplacement, conserver la transaction précédente ; en cas de corruption ou expiration de la génération courante, suspendre toute utilisation, préserver le fichier pour analyse, vérifier le registre externe des séquences et obtenir une nouvelle paire vérifiée de séquences supérieures avant reconstruction dans une base distincte. Ne jamais remettre le plancher à zéro. Cette procédure reste candidate : ancrage externe durable, sauvegarde indépendante, rotation/révocation et distribution non intégrés. Remplacement conjoint conservateur : les cycles indépendants nécessitent une évolution avant exploitation. Les tests emploient uniquement des clés temporaires et des domaines synthétiques.

### Renouvellement indépendant (21f83)
`retain_family(db, family, pair, policy, psl, psl_hash, now, external_floor)` et `recover_family` permettent une transaction et une récupération indépendantes. Les deux ancres publiques épinglées doivent rester disponibles et leurs modules RSA distincts ; les octets et la validité de l'autre liste ne sont pas requis. Le plancher externe reste exclusif à l'écriture et inclusif à la lecture. Une famille expirée, absente ou corrompue ne doit pas invalider une autre famille encore vérifiable. Les API conjointes historiques restent disponibles pour la recette. Ce stockage commun n'isole pas une corruption globale SQLite ; aucune rotation/révocation ni ancre externe durable authentifiée n'est encore intégrée. Répétition locale seulement, aucune diffusion.

## Politique de confiance de recette 21f84
`trust_policy.verify` vérifie un document JSON canonique signé par une racine RSA indépendante, avec empreinte de racine et checkpoint `(epoch, sha256)` obtenus hors du stockage des listes. `transition` compare deux politiques déjà authentifiées : chaînage, planchers monotones, révocations cumulatives et remplacement de clé avec révocation de l'ancien module RSA. `apply` raccorde le contrôle à la rétention/récupération par famille. Les empreintes de revue des corps restent indépendantes. Les tests emploient uniquement des clés temporaires.
Le checkpoint doit être conservé hors du stockage des listes et authentifié par l'opérateur. Aucun avancement automatique ni stockage inviolable n'est fourni. Le schéma de recette ne constitue pas un nouveau protocole Android ni une autorisation de créer une troisième clé officielle. La gouvernance, l'ancrage et la rotation de la racine elle-même nécessitent qualification et accord avant exploitation. Une révocation sans clé de remplacement n'est pas prise en charge : suspendre l'usage de la famille et ne pas exploiter le module en production.

## 21f85–21f86 — cycles, sauvegarde, variation et qualification de distribution

- `cycle.py --help` : préparation locale sur configurations épinglées, journal des cycles Ads 24 h et Security 6 h en UTC, correctifs urgents explicites ; aucun ordonnanceur ni publication.
- `backup.py` : sauvegarde de recette par famille, restauration uniquement d'une famille absente ; l'empreinte de l'archive, la séquence exacte et le checkpoint doivent provenir d'un support indépendant authentifié. La politique de confiance courante est exigée, pas la seule ancienne politique archivée.
- `registry.py --db REGISTRE review-variation SOURCE OBSERVATION CANDIDAT REVUE_JSON JUSTIFICATIF --psl PSL --psl-sha256 HASH` : la revue documentée lie `source_id`, `observation` (entier), `old_sha256`, `new_sha256`, `psl_sha256`, `reviewer`, `reference`, `proof_sha256` et trois attestations `variation_checked`, `scope_checked`, `rights_checked`. Exécuter uniquement après vérification indépendante des pièces. Accepte seulement la dernière observation quarantainée pour variation seule, après recontrôle technique et fraîcheur ; nouvelle observation sans renouveler la date de collecte. Anciennes preuves inéligibles, aucune admission. Aucun changement de droits ou de fiche source ne peut être simulé avec cette commande.
- `distribution.py capture --config CONFIG --config-sha256 HASH --network-label LABEL --wave VAGUE --allow-network --output RECU` : seulement après autorisation de tests réseau, sur les quatre routes officielles déjà autorisées. CONFIG JSON contient `psl` (chemin), `psl_sha256`, `profiles` (clés `advertising` et `security`). Chaque profil contient `manifest_url`, `body_url`, `key` (PEM public, jamais privé), `key_sha256`, `body_sha256` (empreinte indépendante revue), `source`, `floor` (entier). Chemins relatifs au dossier du JSON ; empreintes obtenues indépendamment de l'hébergement. Les quatre routes sont contrôlées avant connexion et aucun domaine des listes n'est contacté. Ce CLI n'a pas été exécuté contre un hébergeur réel.
- `distribution.py compare --receipt R1 --sha256 H1 --receipt R2 --sha256 H2 --receipt R3 --sha256 H3 --receipt R4 --sha256 H4 --output RAPPORT` : reçus canoniques épinglés de deux vagues distinctes, deux réseaux déclarés par vague, mêmes routes et clés/PSL, séquences renouvelées. Le contrôle de cohérence ne prouve pas l'indépendance réelle des réseaux ni l'authenticité d'une attestation opérateur ; conserver les preuves brutes, les documents de droits et les traces de recette indépendantes. Ne pas considérer le rapport comme une autorisation ou une validation opérationnelle.

### Révision locale d'une fiche (21f87)
`python3 filter-lab/registry.py --db REGISTRE revise FICHE.json --rights-evidence JUSTIFICATIF --expected-hash SHA256_ACTUEL --reviewer OPERATEUR --reference REFERENCE` ; `--reactivate` est explicite et réservé aux sources désactivées avec droits déclarés compatibles. Une révision conserve l'identité, la provenance, la famille et la sémantique ; un changement de provenance exige un nouvel identifiant. Nouvelle revue datée et justificatif borné à 4 Mio, historique conservé, collecte postérieure ou égale à la révision obligatoire. Les preuves anciennes ne sont plus éligibles ; le baseline de contenu demeure. Aucune admission, qualification juridique ou publication n'est accordée.

### Collecte HTTPS candidate (21f88)

`python filter-lab/collect.py --db REGISTRE source-id --destination DOSSIER --psl PSL.zip --psl-sha256 EMPREINTE --authorize-network` (dossier existant, consentement réseau spécifique préalable). Collecte une seule source active déclarée compatible ; aucune redirection, proxy implicite ou compression. HTTPS avec validation du nom et de la chaîne de certificats par le système, résolution unique et connexion à une adresse publique vérifiée. Limite de 4 Mio, délais de socket et budget temporel vérifié entre opérations. Un DNS bloqué ou des en-têtes HTTP envoyés au ralenti peuvent dépasser ce budget : utiliser une limite externe de processus avant exploitation. Les réponses sans Content-Length ou fragmentées sont refusées. Les octets sont conservés dans un répertoire unique, avec SHA-256, puis passent par le registre ; une variation est mise en quarantaine. Aucun droit ni fraîcheur éditoriale amont n'est prouvé par le téléchargement. Aucun renouvellement automatique, quota global ni reprise automatique n'est activé. Tests transport simulé uniquement. Ne pas lancer sur Internet sans autorisation.

### Collecte par lot bornée (21f89, candidate)
`python filter-lab/batch_collect.py --help` décrit les arguments. L'opérateur fournit explicitement les identifiants de sources, le registre, le dossier de destination, le PSL et son SHA-256, le budget d'octets de corps (`--bytes`), de secondes (`--seconds`), de tentatives (`--attempts`) et `--authorize-network` uniquement après consentement approprié. Une tentative réserve jusqu'à 4 Mio, sans remboursement en cas d'échec. Une seule relance après erreur transport transitoire et délai d'une seconde, si budget disponible. Les refus TLS/politique ne sont pas relancés. Le rapport distingue refus et non-tentatives ; aucune admission ni publication. Le budget n'est ni un quota persistant entre exécutions ni un compteur de trafic réseau total. Le délai de téléchargement isolé ne borne pas le traitement SQLite/PSL ni tous les coûts de création/arrêt du processus. Qualification TLS réelle à effectuer avec autorisation. Ne pas invoquer directement le worker interne.

### Quota journalier persistant (21f101)
La CLI `batch_collect.py` exige désormais `--quota-db CHEMIN --daily-bytes N --daily-attempts N`, en plus du budget par invocation. Utiliser une base locale privée unique pour tous les lots. Réservation SQLite transactionnelle avant chaque tentative, sans remboursement, renouvellement à minuit UTC. Un changement de plafond ou un recul vers un jour antérieur est refusé ; ne pas effacer la base pour contourner ce refus. Les appels Python historiques restent disponibles sans quota pour les tests ; la CLI unitaire historique n'est pas couverte. Le quota porte sur les réservations de corps HTTP, pas sur tout le trafic ; ni restauration d'une ancienne base, ni manipulation de l'horloge vers le futur, ni utilisation d'une autre base ne sont empêchées. Paramètres à approuver avant exploitation ; aucun réseau réel testé.

### Collecte et préparation dans un même cycle (21f102)

`python3 filter-lab/collect_cycle.py --help` : configuration de production épinglée, liste explicite de sources de la même famille, quota journalier commun, autorisation réseau explicite. Le créneau est réservé avant collecte ; une source refusée bloque la préparation et l’export du dernier cycle. Les preuves ne sont pas renouvelées automatiquement. Utiliser uniquement en laboratoire autorisé.

### Quota commun des CLI (21f103)
La commande unitaire `collect.py` exige également `--quota-db CHEMIN --daily-bytes N --daily-attempts N`, avec la même base que les lots et cycles. Une seule tentative, 30 secondes et 4 Mio au maximum. Les trois CLI refusent les chemins de bases identiques ou alias physiques existants. Les API internes ne constituent pas une frontière de sécurité ; utiliser exclusivement les CLI documentées et une base privée commune. Pas d'autorisation réseau implicite.

### Collecte Hosts exacte (21f133)
Le champ facultatif `source_format` de la fiche du registre vaut `candidate` par défaut (comportement historique), ou `hosts` exclusivement avec `family=advertising` et `semantics=deny-exact`. Déclarer explicitement le format lors de l'enregistrement ; changer le format d'une source exige un nouvel identifiant et une revue indépendante. Les droits, les budgets et le consentement réseau existants restent obligatoires. Le collecteur préserve `source.hosts`, produit `conversion.json` et, uniquement si compatible, `candidate.txt` dans un dossier unique. Le registre reconvertit l'original, vérifie son SHA-256 et l'égalité exacte du corps, et lie le rapport de conversion à l'observation. Une conversion refusée conserve les données brutes et son rapport si celui-ci a pu être produit ; aucune observation admissible n'est créée. La commande `observe` historique sans fichier brut n'admet pas les fiches Hosts ; passer par la collecte (ou l'API interne de test avec original et empreinte). Conserver le dossier d'acquisition en stockage privé et sauvegardé ; les empreintes n'attestent pas à elles seules de l'origine éditoriale, de la date, de la licence ou de l'indépendance des preuves. La révision de variation conserve l'observation d'origine et sa conversion ; aucune relecture automatique des fichiers bruts archivés à la signature. Aucun droit, admission, C3 ni publication ne découle de la conversion.

### Surveillance locale des cycles (21f138)

`python3 filter-lab/monitor_cycle.py --db CHEMIN` produit un rapport JSON local sur le journal existant, ouvert en lecture seule. Code 0 : aucune alerte détectée ; 1 : alerte ; 2 : journal absent, illisible ou invalide. Vérification des créneaux UTC précédent et courant, respectivement 6 h Security et 24 h Ads, de l'âge de préparation et de la cohérence du candidat retenu. Un correctif urgent ne remplace pas un créneau régulier. Le créneau courant manquant reste en attente jusqu'à son échéance ; le précédent manqué est signalé, y compris au démarrage sans historique. L'âge est celui de la préparation, pas celui des preuves sources ni de l'expiration d'une liste signée. Rapport sans données de navigation, aucune notification externe, aucune action de récupération automatique. À raccorder à un ordonnanceur local autorisé ; aucun ordonnanceur installé. Un résultat sans alerte ne qualifie ni source, ni signature, ni protection.

### Point d'entrée ordonnanceur hors ligne (21f139)

`python3 filter-lab/schedule_cycle.py --db JOURNAL --security-config SEC.json --security-sha256 HASH_SEC --advertising-config ADS.json --advertising-sha256 HASH_ADS` exécute un tick local, Security puis Ads, sur configurations épinglées. Utiliser des chemins absolus, un compte local dédié et une seule base privée. Une invocation périodique (par exemple toutes les 15 minutes, à valider sur l'hôte d'exploitation) couvre les créneaux UTC courants ; le journal transactionnel déduplique les réservations. Pas de rattrapage des créneaux historiques. Code 0 : préparation réussie ou créneau déjà réussi pour les deux familles ; 1 : au moins un refus, échec, abandon ou erreur ; 2 : erreur globale/CLI. Les exceptions attendues d'une famille n'empêchent pas l'autre. Le moniteur reste nécessaire pour la fraîcheur et l'intégrité. Une interruption laissant un cycle `running` exige une vérification indépendante de l'arrêt du worker puis `cycle.py --db JOURNAL abandon FAMILLE TOKEN --worker-stopped` ; le prochain créneau peut reprendre. Pas de réutilisation automatique du créneau abandonné ; correctif urgent uniquement par commande explicite existante. Ne jamais effacer le journal pour forcer une relance. Aucun accès réseau, signature, publication ou installation d'ordonnanceur. La collecte autorisée reste séparée ; une configuration locale périmée ne devient pas fraîche par répétition. Tester les droits, la rotation des journaux, les limites de durée et le comportement de l'ordonnanceur Windows/Linux avant exploitation.

### Révocation de la racine (21f140)

Le vérificateur de confiance de répétition refuse un document qui révoque le modulus_id de sa racine épinglée. Une nouvelle racine nécessite une procédure indépendante et une autorisation ; aucune substitution automatique. La rotation d’une clé de famille reste distincte et ne modifie pas le paquet valide de l’autre famille. Ces contrôles hôte ne constituent pas une qualification opérationnelle.

`backup.inspect_store(path, expected_sequences, trust_args)` : diagnostic local de recette en lecture seule (SQLite `mode=ro`), sans création de base manquante. Les deux séquences exactes et les paramètres de confiance actuels doivent provenir du registre indépendant. Une seule lecture SQL bornée capture les deux familles, puis chaque famille est revérifiée séparément. `verified` signifie uniquement conformité cryptographique locale à ces paramètres ; `unavailable` ne distingue pas la cause et n'autorise aucun blocage, retour arrière ou publication. Une base illisible doit être conservée pour analyse ; restaurer dans un nouveau stockage distinct avec `restore`, à partir d'une sauvegarde indépendante et de la politique courante. Aucun rétablissement automatique d'une liste expirée. Cette inspection ne garantit pas l'absence de fichiers auxiliaires SQLite en mode WAL, ni l'état physique Android.

### Dimensionnement de la recette (21f150)

Le rapport qualité inclut `sample_plan` : minima sans erreur, dénominateurs observés et déficits optimistes par métrique. Les tailles ne sont pas additives : un vrai positif contribue à la précision et au rappel. Les erreurs peuvent augmenter les besoins. Les groupes doivent être indépendants, documentés et représentatifs ; la fraction positive observée ne permet pas de déduire la précision en trafic réel. Aucun changement de porte qualité ni admission.


### Renouvellement à signature déléguée bornée (qualification)

`renewal_cycle.tick_delegated(host_db, journal_db, independent_pins, key_supplier, clock_ms=..., **inputs)` raccorde la réservation authentifiée à la signature RSA de la seule famille admissible, à la vérification indépendante et au commit atomique du simulateur. La fonction fournisseur reçoit la famille et l'empreinte DER publique attendue ; elle renvoie le chemin d'une clé PEM déléguée dédiée, jamais la clé racine. Aucune clé n'est lue avant la vérification de la réservation et des bornes ; une clé racine ou de l'autre famille est refusée avant signature. Le chemin doit être protégé, sans autre écrivain, et rester immuable pendant l'opération. POSIX refuse les droits groupe/autres ; sous Windows l'ACL restrictive du compte de service doit être vérifiée par l'opérateur. Aucun mot de passe non interactif, aucune copie de clé ni publication. Le fichier PEM non chiffré est seulement une interface de répétition pour un compte isolé (clés jetables en CI), pas une recommandation de stockage de clé de production. Une autorisation finie et explicitement signée par la racine hors ligne est requise ; l'expiration, la révocation ou un contenu changé nécessitent une nouvelle revue. Aucune configuration de production ni ordonnanceur n'est activé par ce code.

### Remise privée du renouvellement délégué

`python3 filter-lab/renewal_package.py --help` expose la chaîne locale complète : réservation, signature déléguée limitée au corps inchangé, contrôle du manifeste et création atomique d'un ZIP privé. Elle ne contient aucun client d'hébergement. La politique de confiance utilisée est celle de **répétition** (`pepouz.filterlab.trust.rehearsal.v1`), pas une délégation admise en production.

Entrées du dossier de revue : `policy.json`, `policy.sig`, `root-public.pem`, `advertising-public.pem`, `security-public.pem`, `authorization.json`, `authorization.sig`, `public_suffix_list.dat`. Dossier snapshot : uniquement `_headers` et le manifeste, corps et attribution de chaque famille hébergée (Ads seule ou Ads + Security). Le fichier de contrôle **indépendant** exige `schema=pepouz.filterlab.renewal-input.v1`, `family`, `accepted_sequence`, `root_sha256`, `policy_epoch`, `policy_sha256`, `authorization_sha256`, `psl_sha256`, `snapshot_sha256` (dictionnaire nom → SHA-256). Son empreinte doit être reçue par un canal fiable, non calculée à partir d'une source non authentifiée.

Exemple de la commande de répétition (chemins et empreinte à fournir par l'opérateur, clé de test uniquement) :
```sh
python3 filter-lab/renewal_package.py --review-dir revue --snapshot-dir image \
  --pins controle.json --pins-sha256 EMPREINTE_INDEPENDANTE \
  --family advertising --journal renouvellement.sqlite --output candidat.zip \
  --delegated-key cle-de-test.pem --authorize-local-delegated-signature
```
Le journal est dédié et doit rester privé, distinct de la mémoire individuelle Filter Lab. Sur Windows, protéger le dossier et la clé par ACL ; le contrôle de mode POSIX ne s'y applique pas. Le système de fichiers de destination doit supporter les liens physiques. Un ZIP existant n'est jamais écrasé : il est revalidé avant retour de la quittance, sans rouvrir la clé si la reprise est valide. Le ZIP n'inclut ni clé privée ni journal, uniquement l'image statique et `qualification.json`. Les fichiers de la famille partenaire restent inchangés ; leur fraîcheur n'est pas attestée. Expiration, incohérence d'identité, archive modifiée et échec d'écriture refusent la remise. Aucune admission, activation ou publication officielle ne découle de cet outil ; le vrai déploiement et la délégation acceptée par Android restent des portes distinctes.

### Sélection automatique Security (C3, qualification privée)

Le cycle local offre désormais une sélection automatique des preuves Security existantes : dans une configuration **indépendamment épinglée** de `cycle.py` / `schedule_cycle.py`, remplacer uniquement le champ `selection` (habituellement un fichier CSV et son SHA-256) par `{"mode":"all-current-c3-security"}`. Les autres entrées restent obligatoires : registre distinct en lecture seule, corpus de validation/développement, politique, PSL, et ancienne liste épinglée lorsqu'il ne s'agit pas d'une première qualification.

La sélection évalue la population distincte domaine/catégorie sur un seul snapshot SQLite, sans déduire une règle suffixe d'une observation exacte/URL. Seuls les C3 actuels avec preuves de portée, droits et lignées revues sont retenus ; chaque exclusion est comptabilisée. Un dépassement de capacité (150 000 couples au maximum) refuse le lot entier plutôt que de tronquer. La qualité statistique Security, les exceptions, les conflits, la fraîcheur, les régressions et **zéro faux positif observé** restent des portes bloquantes. Le manifeste privé rend compte des ajouts/retraits par rapport au prédécesseur. Si aucun C3 ne subsiste, le cycle est refusé sans corps à signer. Un cycle refusé interdit l'export de l'ancien candidat en tant que nouveau ; l'autre famille demeure indépendante.

L'intégration utilise le journal de cycles et le plan de signature existants. La CI teste la chaîne entière avec des preuves et corpus synthétiques (3000 positifs, 30000 négatifs Security, signature RSA de test), puis le refus à expiration. Les données réelles ne sont pas assimilées à ces fixtures : les licences, la portée, l'indépendance et la représentativité réelles restent à établir avant admission. Aucune nouvelle source ou signature de production, aucun changement de la mémoire privée ni activation publique.

Le plan de signature de qualification accepte également `--auto-expiry` : `--expires` devient le plafond indépendant de validité (et non une autorisation). La fin réelle est choisie en fonction de la famille et de la première échéance des preuves retenues, de la fraîcheur des corpus, des observations et des droits de source. Une marge d'une seconde évite les frontières inclusives/exclusives incohérentes. Les preuves sont revérifiées aux deux extrémités de l'intervalle avant réservation ; aucun numéro n'est consommé si le lot est refusé. Le journal de séquences est distinct et refuse les autres schémas SQLite. Comme tout contrôle sur snapshot, cela ne garantit pas l'absence de révocation postérieure : le signataire devra toujours revérifier l'autorité immédiatement avant signature. Aucun secret ni déploiement.
