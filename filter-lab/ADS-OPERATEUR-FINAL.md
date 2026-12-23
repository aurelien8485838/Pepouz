# Passage Ads direct → délégué et cycle opérateur (qualification)

Aucune activation ou publication implicite. Ne jamais déposer la clé racine,
l'ancienne clé Ads directe ou la clé APK dans GitHub, dans un ZIP de recette ou
dans une conversation. Seule la nouvelle clé Ads déléguée peut être placée
dans l'environnement CI autorisé ; le jeton Pages doit être strictement
limité et reste distinct de la clé. Pas de nouvelle dépense.

## Kit opérateur Windows et revue indépendante

Le kit expédié séparément regroupe les scripts exacts du commit, le PEM direct
public et le PSL déjà revus. Vérifier son SHA-256 hors archive avant extraction.
Les lanceurs numérotés 0 à 6 utilisent le même dossier local
`%USERPROFILE%\Pepouz-Ads-Transition`. Les étapes 1–3 suffisent pour la
première validation : capture HTTPS en lecture seule, clés créées hors ligne
et export de `Revue-publique-Ads.zip`. Le nouveau
`scripts/export-ads-offline-review.py` ne parcourt jamais le dossier privé :
il vérifie la signature directe, le corpus, les notices, le PSL, les trois
PEM/DER publics RSA-3072 distincts et les rapports exacts avant de créer le ZIP.
La commande `verify` refait ces vérifications sans extraction du ZIP.
L'opérateur transmet exclusivement ce fichier pour contrôle indépendant avant
signature racine (étape 4). Les étapes suivantes nécessitent les empreintes
confirmées séparément. Ne pas transmettre l'intégralité du dossier opérateur.

## Commande opérateur regroupée (PC Windows ou Linux)

Utiliser le checkout revu, Python 3 et OpenSSL. Créer un dossier opérateur
hors du checkout et hors synchronisation cloud, protégé par ACL privées
sous Windows (permissions 0700 sous POSIX). L'outil ne demande pas la clé
APK, ne modifie aucun secret GitHub et ne publie rien.

Exemple PowerShell, depuis le checkout (remplacer les chemins et les pins
par les valeurs réelles, ne pas les déduire d'un fichier non vérifié) :

```powershell
$w = "$HOME\Pepouz-Ads-Transition"
$op = ".\scripts\operate-ads-offline.py"
python $op capture --workspace $w --psl "CHEMIN_PSL_REVU" --allow-network
# Déconnecter le PC du réseau pour les étapes suivantes.
python $op keys --workspace $w --consent-offline
python $op root --workspace $w --previous-pins-sha256 PIN_INVENTAIRE --root-sha256 PIN_RACINE_PEM --rights-reviewed --consent-offline
python $op request --workspace $w --record-sha256 PIN_RECORD
python $op sign --workspace $w --record-sha256 PIN_RECORD --request-sha256 PIN_REQUEST --consent-offline
```

- Capture : G3 est épinglée à partir de références indépendantes existantes ;
  si G4 direct a été publiée, utiliser `--generation 4 --manifest-sha256 PIN_G4`
  avec son empreinte indépendamment vérifiée. Le script ne fait que des GET et
  refuse une génération mélangée, expirée ou inattendue. Le PSL exact du kit
  CI744 est utilisable s'il correspond au pin déjà revu. La capture requiert
  une connexion réseau sur le PC et les cinq fichiers vérifiés, pas une clé privée.
  Relancer la capture est permis : si le dossier existe, sa liste exacte de
  fichiers et tous ses octets doivent correspondre à une nouvelle observation
  HTTPS et à la vérification cryptographique (y compris échéance). Le dossier
  est alors conservé sans réécriture. Sinon, arrêt explicite ; ne supprimer
  ni remplacer aucun fichier ou clé pour contourner le refus.
- Le dossier `private/` contient les trois rôles chiffrés séparés : root,
  delegate et security-reserved. Chaque clé demande sa propre passphrase.
  Le script préserve les rôles déjà créés ; ne pas effacer un dossier partiel
  pour contourner un refus. Le rôle Security ne signe aucun flux.
- Conserver indépendamment les empreintes affichées : inventaire capture,
  PEM de la racine (anchor-review.json), record signé, demande et handoff.
  De nouvelles signatures ne sont possibles qu'avec les pins correspondantes.
  La demande propose une échéance 14 jours après l'ancien filtre ; modifier
  l'échéance seulement lors de la demande, dans les limites du mandat.
- Seul `public/handoff/` (et, pour le worker, la revue publique et le record
  associé) est destiné à la recette Android/Pages. **Ne jamais copier le dossier
  opérateur entier**. Le pin du handoff affiché sert à préparer Android 0.9.4.
- L'adaptateur CI accepte la clé chiffrée du seul rôle delegate et sa
  passphrase dans deux secrets GitHub dédiés ; la décryption a lieu seulement
  si le worker authentifié demande une signature, dans un répertoire temporaire
  privé effacé en fin de cycle. Ne jamais utiliser un secret root/peer/APK.
  Les deux secrets sont accessibles au runner autorisé : le chiffrement ne
  protège pas contre un runner compromis. Aucune configuration réelle de
  secret ni activation de workflow n'est effectuée par ces scripts.

## Entrées et séquence
1. Maintenir le canal direct actuel pour 0.9.2/0.9.3. La génération G3 expire
   le 1 janvier 2027 ; G4 direct devra être renouvelée dans sa fenêtre prévue
   si la migration n'est pas achevée. **Ne pas préparer un mandat de plancher
   G3 et ensuite publier G4 direct sans refaire ce mandat.** Partir de la
   dernière génération directe effectivement admise; conserver son inventaire
   complet (les cinq fichiers Pages, y compris _headers), les empreintes exactes
   indépendamment vérifiées et le PSL épinglé. Le fichier d'inventaire est JSON
   canonique, trié, séparateurs virgule/deux-points sans espaces, sans LF final.
2. Sur PC hors ligne, utiliser une nouvelle racine RSA chiffrée, une clé Ads
   déléguée différente, et une troisième ancre publique distincte réservée
   à Security (aucun flux Security n'est autorisé par le mandat Ads).
   Le script existant create-ads-signing-key.py permet de créer une clé
   chiffrée locale dans de nouveaux dossiers séparés. Les trois rôles et
   l'ancienne clé directe ne doivent jamais partager le même modulus.
3. `scripts/prepare-ads-root-review.py --help` : signer la politique initiale,
   l'autorisation exacte du corpus et le mandat v2 sur le PC hors ligne,
   uniquement après revue indépendante. Le script produit exclusivement le
   dossier public review/, transition-record.json et root-review.json. Il
   demande une passphrase locale et vérifie chacune des signatures. Durée
   par défaut 80 jours, quatre générations autorisées, maximum 90 jours et
   huit générations. Les empreintes de la politique et du record doivent
   être conservées indépendamment de ce dossier.
4. `scripts/prepare-ads-initial-transition.py --help` : exporter la demande
   exacte de seed (message canonique sans signature) puis faire signer le
   message par la clé **déléguée** localement. Un second appel, avec la
   signature binaire et le SHA256 indépendant de request.json, vérifie le
   seed, construit android/ et hosting/ et next-worker-record.json.
   Le seed ne doit pas être publié à ce stade. Le dossier Android contient
   uniquement les clés publiques, le mandat et le filtre signé, avec épingles
   distinctes pour le root, l'ancien direct et le delegate. La génération
   reste strictement supérieure au plancher accepté.
5. Intégrer le profil v2 réel à un candidat Android privé, avec les pins
   revues séparément et un seed encore frais. Vérifier le transfert du cache
   direct sur smartphone, puis autoriser séparément le changement du canal
   public. Un ancien APK direct ne reconnaît pas le delegate : ne basculer le
   canal existant qu'après la recette et la décision sur la compatibilité des
   anciens clients. L'outil explicite ci-dessous prépare cette activation sans publication implicite.

## Activation initiale du seed (après recette Android)
Le nouvel outil `scripts/activate-ads-initial-transition.py` reprend les entrées
de la préparation hors ligne : revue publique complète, ancien record et pin,
ancien snapshot exact, clé directe **publique** et pin PEM, répertoire handoff
complet et SHA-256 du rapport handoff validé indépendamment.

Exemple de qualification, avec chemins et empreintes réels à substituer :

```text
python scripts/activate-ads-initial-transition.py --review-dir REVIEW --record OLD_RECORD --record-sha256 OLD_PIN --previous OLD_HOST --previous-direct-public DIRECT_PEM --previous-direct-sha256 DIRECT_PIN --handoff HANDOFF --handoff-sha256 HANDOFF_PIN --state PRIVATE_STATE --allow-network
```

- `PRIVATE_STATE` : répertoire privé existant hors checkout, unique et
  conservé sur le PC opérateur. Aucun secret de signature nécessaire.
- Le programme reconstruit cryptographiquement le handoff (Android, Pages,
  prochain record) et relit le canal réel. Sans consentement de publication,
  aucun jeton Pages n'est demandé. Résultat `QUALIFICATION_ONLY` si le
  prédécesseur direct est encore présent.
- Uniquement après recette de l'APK compatible et décision explicite quant
  aux anciens clients, ajouter **les deux** options
  `--migration-reviewed --execute-reviewed-publication`. Toutes les
  écritures Pages doivent être suspendues ailleurs ; le jeton Pages est
  lu depuis `CLOUDFLARE_API_TOKEN` et b3sum doit être disponible.
- La tentative est persistée au même emplacement avant POST ; après
  résultat ambigu, ne jamais changer de répertoire ni effacer le témoin.
  Une cible exacte déjà hébergée peut être confirmée sans nouveau POST,
  même si le prédécesseur a expiré, tant que la cible reste valide.
- `worker_initialization_eligible: true` signifie exclusivement que la
  cible déléguée exacte a été relue et vérifiée. Le record de départ du
  worker est `HANDOFF/next-worker-record.json` avec le pin
  `checkpoint_sha256` du rapport indépendant. L'initialisation distante
  reste une opération séparée ; elle ne doit pas précéder cette relecture.
- Aucun test ici ne constitue une preuve de compatibilité physique, ni une
  autorisation de publication. La protection de l'ancien client direct
  doit être résolue avant de changer le canal partagé.

## Cycle suivant, une fois le seed réellement hébergé et admis
- `scripts/operate-ads-pages.py initialize` initialise deux SQLite privés
  distincts uniquement après relecture authentifiée du seed hébergé et
  validation du checkpoint indépendant. Dossier neuf hors checkout.
- `status` affiche le checkpoint et le reçu éventuel.
- `stage` vérifie le prédécesseur et le mandat puis prépare une seule remise
  exacte ; clé Ads déléguée uniquement et uniquement si le filtre est dû.
- `publish` sans consentement est une qualification sans jeton. L'option
  `--execute-reviewed-publication` et le reçu exact sont nécessaires pour
  la publication réelle. Le jeton Pages est lu au dernier moment depuis
  CLOUDFLARE_API_TOKEN. Le transport qualifié utilise b3sum. Après une
  tentative ambiguë, le même appel peut uniquement réconcilier la cible
  observée ; il ne fait pas un deuxième POST.

Le stockage local doit être réservé à un seul écrivain (ACL privées Windows
ou permissions POSIX). Ne jamais supprimer ni recréer les SQLite pour
contourner une erreur. Les runners GitHub Actions sont éphémères : pour
l'autonomie PC éteint, il faudra encore un stockage privé durable et un
contrôle anti-restauration indépendant, plus l'environnement de secrets et
la qualification de déploiement. Ce lot ne prétend pas résoudre cette
persistance distante. Un mandat fini exige un renouvellement racine hors
ligne et une nouvelle ancre/qualification Android avant son expiration.

## Exécution distante (qualification, stockage Ads séparé)
Le programme `scripts/operate-ads-remote.py` reprend le même worker et les mêmes
vérifications, sans dépendance supplémentaire. Il conserve sur la branche dédiée
`ads-renewal-state` du dépôt privé déjà prévu pour Filter Lab un seul état
canonique (checkpoint, journal Ads, remise Pages si en attente). Il ne touche
pas au brouillon de sauvegardes heuristiques. Aucun fichier de clé ni jeton dans
l'état. Les deux SQLite sont reconstruits en mémoire ; un runner peut disparaître
entre deux appels. La branche doit être créée séparément avec un commit à arbre
vide, GitHub Actions et Pages désactivés dans le dépôt privé.

- Provisionner uniquement après admission du seed hébergé :
  `--seed RECORD --seed-sha256 PIN --review-dir REVIEW --allow-network --initialize-head COMMIT`.
  La commande refuse un arbre non vide ; aucune publication à l'initialisation.
- Même commande sans `--initialize-head` : restauration stricte, signature
  déléguée si due (option `--delegated-key`), stockage de la remise et qualification
  sans publication. L'identité du seed reste épinglée hors de la branche.
- Une fois la publication déléguée autorisée, la même commande avec
  `--execute-reviewed-publication` réalise un cycle complet. Utiliser uniquement
  un jeton fine-grained limité au dépôt privé (Contents lecture/écriture),
  `PEPOUZ_ADS_STATE_TOKEN`, et un jeton Pages distinct. Ni racine ni clé APK.
- Un commit unique compare le parent Git ; la mise à jour est non forcée et
  relue avant l'accès au jeton Pages. Un conflit ou résultat Git ambigu bloque
  l'opération. Après tentative Pages ambiguë, la reprise ne fait qu'une relecture
  authentifiée, jamais un deuxième POST. Une confirmation est sauvegardée à son tour.
- Précondition essentielle : écrivain unique côté Pages et branche d'état
  append-only, sans restauration, suppression ni force-push ; verrouiller les
  droits d'écriture. La protection serveur contre une restauration volontaire
  par un administrateur n'est pas prouvée. Le contrôle du seed et de la génération
  réellement hébergée ne remplace pas un témoin indépendant anti-restauration.
  Aucune branche, clé, planification ni publication réelle n'a été activée par ce lot.

Avant activation, configurer une tâche périodique monowriter sur la branche
de production revue, environnement dédié et accès restreints ; le script doit
échouer et être surveillé si le mandat arrive à terme ou l'état ne correspond
plus à l'hôte. Le renouvellement périodique concerne le corpus Ads exact
autorisé, non l'admission automatique de nouveaux domaines.

Le modèle `ads-renewal-workflow.yml.example` propose un tick toutes les six
heures, une seule exécution à la fois, sans écriture sur le dépôt code et avec
secrets isolés. Il reste **inactif** hors de .github/workflows ; son installation
nécessite l'admission réelle du seed, la recette du runner (OpenSSL, Python
avec SQLite serialize/deserialize, b3sum), et l'autorisation de publication.
Le runner doit posséder b3sum avant toute réservation de tentative Pages.
Le modèle utilise désormais le PEM Ads **chiffré** et la passphrase du seul
delegate dans `PEPOUZ_ADS_DELEGATE_PEM` et
`PEPOUZ_ADS_DELEGATE_PASSPHRASE`. Le worker vérifie le mandat et l'identité
avant déchiffrement à la demande ; aucun PEM déchiffré persistant n'est requis.
Ne pas convertir ni téléverser la racine hors ligne.

### Témoin de tentative indépendant de la branche
Chaque tentative Pages exige désormais, après le CAS du checkpoint, la
création unique de la référence Git `refs/tags/pepouz-ads-attempt-v1-SEQUENCE`
dans le dépôt privé, pointant vers le commit exact de tentative. Aucun jeton
Pages n'est lu sans accusé de création et relecture conformes. Un témoin
déjà présent, une réponse perdue ou un dépôt indisponible bloquent le POST.
Une restauration accidentelle de la branche seule ne peut donc pas autoriser
un second POST pour cette séquence, même si le serveur Pages affiche encore
le prédécesseur. Les tags ne doivent jamais être modifiés ou supprimés.
Ce mécanisme ne protège pas contre un administrateur qui restaure aussi les
tags ou falsifie tout le dépôt ; la politique d'accès reste indispensable.
Aucune référence réelle n'a été créée par la qualification.

## Mise en service automatique (22 décembre 2026) — cette section prime

G4 est hébergée et l'état privé est initialisé. `filter-lab/production-ads/`
contient les seules pièces publiques nécessaires : `seed-record.json`, la revue
signée `review/` et l'image G4 `seed-hosting/`. Aucune clé privée.

### Surveillance
`qualify-official-ads-host.py --monitor` n'épingle plus une génération. Il
authentifie G4 à G7 par la signature déléguée, le mandat racine, le corpus
inchangé et la seule échéance que le worker peut produire. Il échoue si l'hôte
n'est pas vérifiable ou si un renouvellement a plus de 48 h de retard. Un retour
à une génération antérieure est donc visible au plus tard à ce moment-là.

### Calendrier du mandat actuel (heure de Paris)
| Génération | Expire | Renouvelable à partir du |
|---|---|---|
| G4 | 15 janvier 2027, 08:20 | 8 janvier 2027 |
| G5 | 7 février 2027, 08:20 | 31 janvier 2027 |
| G6 | 2 mars 2027, 08:20 | 23 février 2027 |
| G7 (dernière) | 12 mars 2027, 08:42 | mandat à remplacer |

**Suite du mandat.** La 0.9.4 ne connaît que le mandat embarqué : elle n'accepte
plus de filtre Ads après le 12 mars 2027. Les APK suivantes reçoivent les mandats
ultérieurs signés par la racine, sans mise à jour (voir « Renouveler le mandat »).

### Renouveler le mandat ou changer la liste (tous les 80 jours environ)
Sur le PC opérateur, depuis une copie du dépôt :

1. Facultatif, en ligne : `python scripts/renew-ads-mandate.py candidate --candidate NOUVEAU_DOSSIER`
   télécharge la liste AdAway et affiche les domaines ajoutés et retirés.
2. Hors ligne : `scripts\renouveler-mandat-ads.cmd`, ou
   `python scripts/renew-ads-mandate.py sign [--candidate NOUVEAU_DOSSIER]`.
   Une confirmation, deux phrases secrètes, un ZIP **public**.
3. Transmettre ce ZIP. `python scripts/renew-ads-mandate.py install --archive ZIP`
   le vérifie et l'ajoute dans `production-ads/epochs/N`. Après CI verte, mettre à
   jour la référence épinglée des deux workflows de `main`.

La tâche planifiée publie alors le nouveau mandat, relit l'hôte, puis bascule
l'état privé. Aucune variable ni aucun secret à changer. Le ZIP doit être mis en
ligne dans les 21 jours. Un renouvellement ordinaire peut avoir lieu entre-temps :
les séquences du nouveau mandat commencent au-dessus de toutes les précédentes.
Cette même procédure relance le service si l'ancien mandat a expiré.

### Remplacer la clé déléguée (rotation)
À faire si la clé est perdue, exposée, ou par précaution. La racine signe un mandat
qui révoque l'ancienne clé ; celle-ci ne peut plus jamais revenir.

1. Hors ligne : `scripts\remplacer-cle-ads.cmd` crée la nouvelle clé chiffrée dans
   `private/delegate-N`, sans toucher à l'ancienne, puis produit le ZIP **public**.
   Phrases demandées : la nouvelle, deux fois, la nouvelle encore, puis la racine.
2. `renew-ads-mandate.py install --archive ZIP`, puis
   `renew-ads-mandate.py android --output DOSSIER` : pièces publiques de l'APK.
3. Construire, signer et installer cette APK (`SecurityFeedStore.rotateDelegated`).
   **Avant l'étape 4**, sinon les téléphones gardent leur filtre jusqu'à son
   expiration puis perdent le blocage publicitaire jusqu'à leur mise à jour.
4. Épingler le commit qualifié dans les deux workflows de `main`. La tâche publie la
   nouvelle génération sans rien signer.
5. Remplacer les secrets `PEPOUZ_ADS_DELEGATE_PEM` et
   `PEPOUZ_ADS_DELEGATE_PASSPHRASE` avant le renouvellement suivant.

L'étape 4 doit intervenir dans les 21 jours suivant la signature.

### Relancer une tâche GitHub à la main
Sans risque : la surveillance ne retient que le rapport de la dernière tentative.

### Contrôle des accès avant activation
`operate-ads-remote.py --check-access` vérifie en lecture seule le jeton Pages,
la clé déléguée et sa phrase secrète, l'état privé et l'hôte. Il ne signe,
n'enregistre et ne publie rien. Le droit d'écriture du jeton d'état n'est
prouvé que par une écriture réelle ; elle a lieu avant toute tentative Pages.
Chaque cycle de publication revérifie aussi le jeton Pages avant de consommer
une tentative. Les envois idempotents sont repris en cas de coupure.

### Reprise après une tentative non confirmée
Le cycle suivant relit l'hôte. Si la cible est en ligne, elle est confirmée sans
POST. Si l'ancienne génération exacte est toujours servie, les mêmes octets sont
renvoyés, deux fois au plus, chaque envoi ayant son propre tag témoin. Ensuite le
cycle s'arrête en erreur : renouveler le mandat relance alors la chaîne. Ne jamais
modifier la branche d'état ni ses tags.

GitHub peut suspendre les tâches planifiées d'un dépôt public resté 60 jours
sans activité. Vérifier leur état avant toute longue pause du projet.
