# Activation des deux familles signées — protocole de recette 21f55

Jalon 1, chantier 2/5, 6 décembre 2026. **Aucune activation opérationnelle autorisée dans 21f55.** Ce protocole concerne l'opérateur du produit, jamais l'utilisateur de Pépouz’. Il ne crée ni serveur, ni clé privée, ni publication. Le package expérimental reste isolé.

## Porte d'admission commune

| Preuve nécessaire | Situation 21f55 |
|---|---|
| Corpus publicitaire et cyber récents, provenance et droits de redistribution documentés | Non acquis / non qualifiés |
| Sémantique deny-only équivalente, exceptions fournisseur préservées, PSL indépendant et empreinte de revue | Outils prêts ; corpus réels et référence PSL à qualifier |
| Limite de 100 000 domaines par signature, 4 Mio, contrôles combinés du moteur | Garde conservée ; snapshot CERT 127 749 domaines et une alerte suffixe, refus opérationnel |
| Deux clés RSA publiques distinctes (2048–4096 bits), empreintes indépendamment approuvées | Aucune ancre réelle |
| Hébergement HTTPS statique, quatre routes distinctes, coûts et journaux qualifiés | Aucun hébergeur approuvé |
| Renouvellement de chaque paire sur deux réseaux de recette et tests de panne | Simulations hôte seulement |
| Rotation/révocation avec plancher historique conservé | Politique et primitives historiques ; migration réelle non qualifiée |

## Recette de préparation, à exécuter seulement avec des données réellement approuvées

1. Obtenir les octets exacts et la date de chaque corpus. Vérifier les licences, la provenance, les changements de couverture, les faux positifs et le PSL. Pour une source publicitaire au format historique, exécuter `scripts/prepare-advertising-candidate.py` seulement sur une copie de travail ; toute exception ou syntaxe incompatible interdit la conversion. `scripts/review-filter-candidate.py` donne des constats, jamais une approbation. Ne pas tronquer CERT Polska, modifier le plafond ou supprimer des exceptions pour forcer la signature.
2. Sur un poste de signature de confiance, indépendant du serveur de distribution, établir deux clés RSA distinctes. Les clés privées restent exclusivement chez l'opérateur, protégées et non communiquées dans une conversation, un dépôt, un APK ou le serveur. Conserver les preuves d'approbation des clés publiques et les empreintes des fichiers PEM et DER, formats dont les empreintes diffèrent. Par exemple, exporter une clé publique déjà approuvée avec `openssl pkey -pubin -in CLE_PUBLIQUE.pem -outform DER -out CLE_PUBLIQUE.der`, puis calculer `sha256sum CLE_PUBLIQUE.der`. Cette commande ne nécessite pas de clé privée.
3. Signer les octets revus avec `scripts/sign-security-feed.py --family security` ou `--family advertising`, en fournissant source, séquence strictement croissante, expiration en millisecondes, PSL et empreintes de revue. Les paramètres complets sont disponibles via `--help`. La fenêtre restante maximale est sept jours ; aucune prolongation au même numéro de séquence. Vérifier chaque paire avec `scripts/verify-security-distribution.py --family ...` et une ancre obtenue indépendamment du serveur. L'approvisionnement, la revue et la production régulière des paires signées doivent avoir un opérateur et une procédure de continuité ; une signature hors ligne ne signifie pas que le serveur peut générer seul une nouvelle liste authentifiée. Les téléphones n'ont aucune clé privée ni action manuelle à réaliser.
4. Après autorisation, déposer exclusivement les quatre fichiers de distribution (deux manifestes, deux corps) sur l'hébergement retenu. Chaque route HTTPS doit être fixe, sans redirection, paramètres, identifiants, encodage de chemin ambigu ni cache périmé. Tester séparément les deux familles depuis deux réseaux indépendants :

```sh
python3 scripts/probe-security-host.py --allow-network --family security \
  --manifest-url "$SECURITY_MANIFEST_URL" --feed-url "$SECURITY_BODY_URL" \
  --public-key "$SECURITY_PUBLIC_PEM" --public-key-sha256 "$SECURITY_PEM_SHA256" \
  --source "$SECURITY_SOURCE" --floor "$SECURITY_PREVIOUS_SEQUENCE"
python3 scripts/probe-security-host.py --allow-network --family advertising \
  --manifest-url "$ADVERTISING_MANIFEST_URL" --feed-url "$ADVERTISING_BODY_URL" \
  --public-key "$ADVERTISING_PUBLIC_PEM" --public-key-sha256 "$ADVERTISING_PEM_SHA256" \
  --source "$ADVERTISING_SOURCE" --floor "$ADVERTISING_PREVIOUS_SEQUENCE"
```

Les variables sont des données de recette à renseigner, pas des valeurs réelles. Le probe est en lecture seule et ne qualifie pas les domaines ni les droits. Les séquences/planchers sont ceux de la famille et de la chaîne de confiance réellement approuvées. Le premier plancher peut être zéro uniquement pour une nouvelle chaîne initiale, jamais pour restaurer une chaîne existante. Contrôler le renouvellement, les en-têtes HTTP, le TLS, le cache, les paires transitoirement incohérentes, la disponibilité et la confidentialité de l'hébergement.

## Raccordement applicatif préparé en 21f55

`SignedFeedBootstrap.APPROVED` reste `null`. Ne renseigner ce champ fixe à la compilation qu'après revue des preuves ci-dessus et autorisation. Aucune préférence, aucun fichier de configuration externe ni déclaration distante ne sélectionne une ancre. Les deux profils immuables portent l'identifiant de source, l'URL du corps, l'URL du manifeste et le SHA-256 du **DER** approuvé. Les six assets attendus (aucun fourni dans ce lot) sont :

- `signed-security-public.der`, `signed-security-manifest.txt`, `signed-security-domains.txt` ;
- `signed-advertising-public.der`, `signed-advertising-manifest.txt`, `signed-advertising-domains.txt`.

Les deux paires initiales doivent être authentifiées, fraîches et qualifiées. Au premier chargement, le moteur vérifie les empreintes et le format des clés, leur indépendance et les quatre routes ; une erreur de configuration ne sélectionne pas le filtre historique. Il initialise un répertoire privé fixe `signed-filters-v1`, distinct du snapshot expérimental. Les seeds ne sont appliqués que lorsque le plancher authentifié de leur famille est vide. En cas d'absence, expiration ou corruption d'un seed, la famille concernée n'est pas déclarée active. La maintenance existante utilise le même job six heures et des dates indépendantes ; un ancien timestamp publicitaire non signé ne supprime pas le premier contrôle signé. Le transport vérifie la famille et la route fixes avant authentification et téléchargement du corps.

Ce répertoire est le premier espace opérationnel de confiance candidat, et non une procédure de rotation. Ne jamais le renommer, le supprimer ni réinitialiser son plancher pour contourner une erreur de clé ou de séquence. Une future migration exige la procédure de rotation/révocation indépendante et une preuve de conservation des planchers. En cas d'erreur locale irréparable, signaler un état dégradé et utiliser une récupération approuvée, pas un repli non signé.

## Critères de passage

Le changement de configuration, les assets, leurs preuves de qualification et l'adaptation explicite du verrou de tests de cette copie expérimentale doivent faire l'objet d'un diff revu. Exécuter `scripts/test.sh`, `scripts/test-experimental-feed.sh`, les contrôles de confidentialité et les deux tests d'hébergement/vérification. La première installation, les redémarrages, le renouvellement, les choix indépendants, l'expiration, le manque de réseau, le retrait d'autorisation, la latence et les ressources devront être éprouvés avec un APK isolé et de vrais appareils aux jalons 2–3. Aucun push ni publication automatique. Tant que les prérequis réels ne sont pas fournis, ne pas annoncer H1 opérationnel ; avancer les autres chantiers indépendants du jalon 1.

## Contrôle conjoint 21f66
Avant admission, lancer `python3 scripts/verify-filter-bundle.py --help` puis renseigner les deux paires, les empreintes PEM et corps revues, le PSL approuvé, la source et le plancher de chaque famille. La sortie fournit les empreintes DER pour comparaison indépendante avec le bootstrap. Ce contrôle ne remplace ni la revue des licences ni les preuves d’exploitation. Aucun déploiement.

## Mise à jour 21f70 — seuils hors ligne distincts
La porte de signature et de vérification applique désormais 150 000 domaines cyber, 100 000 publicitaires, 4 Mio par corps. Indiquer `--family advertising` pour les outils de revue et de signature publicitaires ; `--family security` pour la cyberprotection. L'ancien tableau 21f55 est historique. Voir AUDIT-21F70.md pour les preuves de capacité : les seuils ne remplacent ni les droits, ni la revue de couverture et du PSL, ni les clés officielles ni les essais opérationnels. Le mode signé demeure désactivé.

## Parcours initial J3 — publicité signée et DNS protecteur

Le bootstrap accepte désormais une configuration publicitaire seule (`security=null`), sans assimiler le DNS protecteur à un corpus cyber signé. Pour la famille publicitaire, la durée maximale est de 30 jours et la valeur proposée est de 14 jours (politique V1.4) ; la famille cyber conserve sept jours. Les indications historiques ci-dessus ne sont pas les paramètres de cette variante.

Ordre de mise en service : revue des droits et du corpus exact ; génération de la clé officielle hors ligne avec `scripts/create-ads-signing-key.py` ; préparation avec `scripts/prepare-j3-offline-delivery.py` ; autorisation distincte du dépôt des deux fichiers publics ; vérification distante avec `scripts/check-j3-operational-candidate.py` depuis deux réseaux indépendants ; revue du bootstrap et de ses trois assets ; qualification APK et autorisation de distribution. Le cache court est seulement un candidat technique, pas une admission automatique. Le DNS protecteur exige sa propre admission. Aucune clé privée dans GitHub, dans l’APK ou dans une conversation.

Ne pas activer `APPROVED` sur la seule foi d’un rapport technique. En l’absence des preuves et de la clé opérateur, conserver le verrou. La variante expérimentale permet les essais sans autoriser une distribution officielle.

## Dossier opérateur initial — 12 décembre 2026

Preuve CI 271, commit fa36fc65 : 6540 règles Ads signées chargées sur émulateur ; réussite après relance du transport Control D, mais deux démonstrations de filtrage non concluantes. Aucun fournisseur supplémentaire admis. Cette preuve ne qualifie ni les droits du snapshot futur ni son hébergement.

### Acquisition et attribution

Source déclarée : https://adaway.org/hosts.txt ; dépôt amont https://github.com/AdAway/adaway.github.io/blob/master/hosts.txt ; auteurs déclarés Kicelo et Dominik Schuermann. Licence déclarée CC BY 3.0, texte https://creativecommons.org/licenses/by/3.0/legalcode.en ; conserver les avis originaux, identifier le corpus et les auteurs/parties d'attribution, lier la source et la licence, indiquer la normalisation et la déduplication en domaines exacts sans extension de portée. Ne pas imposer de restriction supplémentaire sur la réutilisation autorisée par la licence. La déclaration ne prouve pas les droits de tous les contributeurs ; revoir provenance et avis du snapshot exact avant diffusion.

Le dossier interne de revue doit conserver source.hosts, candidate.txt, ATTRIBUTION.txt et review.json produits par acquire-j3-adaway.py, le PSL et son empreinte approuvée, la décision de revue datée et le lien entre le SHA256 candidat approuvé et le SHA256 du corps effectivement signé. Prévoir une attribution accessible avec l'APK et auprès des deux fichiers publics, sans modifier les octets signés. Les rapports internes et la clé privée ne sont pas des fichiers à publier.

### Préparation opérateur Windows

Depuis le checkout de développement, avec Python et OpenSSL disponibles (vérifier avec py -3 --version et openssl version), préparer un dossier de travail hors checkout. Les chemins ci-dessous sont des exemples à adapter. Créer le dossier parent avant les commandes ; les sous-dossiers de sortie doivent être inexistants.

```powershell
py -3 scripts/acquire-j3-adaway.py --allow-network --psl C:\Pepouz-J3\public_suffix_list.dat --psl-sha256 EMPREINTE_PSL_APPROUVEE --output C:\Pepouz-J3\candidate
py -3 scripts/create-ads-signing-key.py --private-dir C:\Pepouz-J3\private --public-dir C:\Pepouz-J3\public-review
```

La première commande exige le PSL obtenu et revu indépendamment ; la seconde est interactive, sur poste de confiance hors ligne, et ne doit être réalisée qu'une fois pour cette chaîne. Ne transmettre que le dossier public-review ; protéger et sauvegarder hors ligne le dossier privé. Ne jamais coller la phrase secrète dans le terminal comme argument ni la communiquer.

Après revue effective des droits, du corps et des ancres, renseigner les empreintes approuvées et les URL HTTPS fixes retenues dans prepare-j3-offline-delivery.py. Séquence 1 / plancher 0 uniquement pour une nouvelle chaîne ; validité initiale 14 jours. Ne pas publier les fichiers ni intégrer l'overlay avant accord distinct et contrôles sur deux réseaux. Ne pas lancer le compte à rebours du manifeste avant que la distribution soit prête. Le paquet produit n'est pas une admission ; les portes APPROVED et APPROVED_ROUTE restent verrouillées.


## Parcours court de livraison locale J3

Décision de simplification : une seule commande après revue indépendante du corpus et du PSL.
Le corpus initial est AdAway ; aucune nouvelle source n'est indispensable à la première recette physique.
Le script `prepare-j3-local-phone-test.py` utilise une clé jetable, une validité de 14 jours et
le profil expérimental. Il ne constitue pas un mécanisme de renouvellement opérationnel.

```powershell
python scripts/prepare-j3-local-phone-test.py --candidate "$HOME\pepouz-candidate" --psl "$HOME\pepouz-psl.dat" --psl-sha256 $ReviewedPsl --body-sha256 $ReviewedBody --attribution-sha256 $ReviewedAttribution --rights-reviewed --sdk "$env:ANDROID_HOME" --output "$HOME\pepouz-phone-test"
```

Prérequis : Python 3.11+, OpenSSL, Gradle compatible, SDK/build-tools 35.0.0 et quatre bibliothèques
natives compilées ; empreintes revues indépendamment et droits effectivement examinés.
Ne pas transmettre de clé privée. La commande ne publie rien. Le paquet expérimental doit être
installé sur un appareil de recette distinct ou après sauvegarde ; ne pas écraser une installation
existante sans accord. Vérifier le rapport et SHA256SUMS avant installation.

CI 338 (49129509705) réussie ; le parcours local complet n'est pas encore exécuté avec le SDK réel.
La recette physique et l'autorisation de distribution restent obligatoires. Pour la livraison durable,
utiliser le parcours de signature opérateur existant et les deux routes HTTPS canoniques, sans
nouveau service serveur si un hébergement statique autorisé suffit.
