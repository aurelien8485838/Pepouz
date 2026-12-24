# Pépouz’ Filter Lab — mémoire privée, stockage gratuit (18/12/2026)

Le dépôt Android/Pépouz’ reste public. Le dépôt distinct prévu est
`aurelien8485838/Pepouz-Filter-Lab-State`, privé, non forké, sans Actions ni Pages.
Créer un brouillon non publié avec le tag `filter-lab-state-v1`. Aucun APK ni
filtre n'y est déposé. Aucun abonnement ou moyen de paiement supplémentaire.

## Fonctionnement
- Export logique SQLite complet, gzip en mémoire, chiffrement AES-256-CBC
  avec clé de chiffrement et clé HMAC distinctes, dérivées de la clé aléatoire
  de 256 bits. Vérification HMAC avant déchiffrement; limites de volume et de
  schéma, aucun fichier temporaire en clair.
- Deux générations chiffrées conservées (64 Mio maximum chacune), troisième
  seulement pendant remplacement. Lecture et authentification de la nouvelle
  sauvegarde avant suppression de l'ancienne. Reprise d'une interruption avec
  trois générations après authentification des deux plus récentes.
- Le stockage refuse un dépôt public, un fork, une release publiée, un fichier
  inattendu, un digest incohérent, une génération future ou sous le plancher,
  un historique absent sans amorçage explicite.
- Exécution avec un seul rédacteur. L'API Github ne garantit pas de CAS sur les
  assets; pas d'exécution concurrente manuelle avec la planification.
- Le moteur continue à produire exclusivement des candidats de recherche;
  le rapport public ne contient ni domaines individuels ni SQLite ni clé.
- L'option reste désactivée par défaut. Aucun accès réseau au dépôt privé
  pendant les tests de qualification.

## Provisionnement réel — 19/12/2026
- Dépôt privé réalisé et confirmé par GitHub : ID 1502781293.
- Brouillon `filter-lab-state-v1` : ID 488713117, vide, strictement non publié.
- GitHub Actions désactivées dans le dépôt d'état avec accord PO ; Pages inactif.
- Pépouz’ principal : environnement `filter-lab-state` ID 31367001601 créé,
  règle exacte de branche `main`, variable d'environnement
  `PEPOUZ_STATE_RELEASE_ID=488713117`; aucun secret ni activation.
- CI25 (50432589085, commit 3abd81d278c8ce2ec4274404e25030bd3e820251) :
  507 tests et collecte réelle réussis, évolution sans alerte, G3 vérifiée.
- La cible réelle est épinglée à ses deux identifiants numériques. Un déplacement,
  une recréation ou une modification du brouillon requiert une nouvelle qualification.

## Configuration future (non activée)
1. Dépôt et brouillon déjà créés, sans abonnement supplémentaire. Confirmer
   le plan gratuit avant toute activation ; aucun workflow dans ce dépôt.
2. Préparer localement une clé aléatoire indépendante de 32 octets (hexadécimal),
   un jeton GitHub fine-grained limité au dépôt dédié, Contents lecture/écriture,
   et l'identifiant numérique du brouillon. Ne jamais communiquer les clés,
   les jetons ou leur contenu dans une conversation.
3. Avant d'installer les secrets, exécuter localement dans un terminal
   interactif `python scripts/inspect-filter-lab-state.py --allow-network`.
   Le jeton et la clé sont demandés sans écho, jamais passés en argument.
   Le contrôle effectue uniquement des lectures, confirme la cible et, après
   amorçage, authentifie tous les fichiers, compte les lignes sans les exposer
   et vérifie leur chaîne de parenté. Pour attester la présence d'une ancre
   indépendante, ajouter `--anchor-slot N --anchor-sha256 SHA`. Le résultat
   EMPTY_READ_ONLY ne prouve ni le droit d'écriture ni la restauration réelle.
   AUTHENTICATED_UNANCHORED ou INTERRUPTION_REVIEW_REQUIRED ne sont pas un
   feu vert. Conserver une copie de la clé hors ligne dans un gestionnaire
   de mots de passe ou un support chiffré, jamais dans le dépôt ou le chat.
   Injecter ces valeurs par un mécanisme de secrets approuvé par le propriétaire :
   `PEPOUZ_FILTER_STATE_KEY`, `PEPOUZ_STATE_TOKEN`, `PEPOUZ_STATE_RELEASE_ID`.
   Conserver la clé de chiffrement hors ligne : sa perte rend l'historique illisible.
4. Recette réelle : amorçage explicite `--remote-state --state-minimum-slot 0
   --state-bootstrap` avec les options habituelles, puis exécution suivante
   `--remote-state --state-minimum-slot N --state-checkpoint-sha256 SHA`
   où N et SHA sont le slot et le digest chiffré confirmés indépendamment. Ne pas réamorcer en cas de perte d'accès ou d'intégrité.
5. Mode automatisé : après amorçage réussi sur main, `--state-auto-anchor`
   vérifie l'artefact dédié du dernier cycle planifié ou manuel de main dont
   l'acquisition et le checkpoint ont réussi, même si la surveillance indépendante
   a échoué ensuite. Il vérifie la tentative, les étapes, le SHA-256 et la provenance GitHub. Le digest de l'enveloppe chiffrée et le
   slot forment l'ancre ; le nouveau backup authentifie le digest de son parent.
   Un descendant non rapporté est réconcilié avant tout nouveau cycle.
   L'ancre étant conservée dans un artefact de sept jours, une absence
   d'historique de six jours déclenche l'arrêt sécurisé (pas d'amorçage implicite).
   Un échec du premier amorçage après upload requiert une recette manuelle
   avant reprise, avec les deux valeurs indépendantes; le mode manuel recover
   ne permet pas de choisir arbitrairement un slot sans digest. Ce dispositif n'offre pas de protection contre la compromission
   simultanée du compte GitHub principal et du stockage/clé.
6. Avant activation réelle : tester l'API avec le dépôt dédié, configurer le
   seul rédacteur, vérifier la confidentialité des rapports et les quotas.
   Aucun secret ni publication dans la CI de qualification.

Les limites de GitHub Free sont susceptibles de changer; aucun passage payant
automatique n'est prévu. Ne jamais lancer d'Actions dans le dépôt d'état.

Format logique v2 avant premier déploiement : liaison authentifiée avec la sauvegarde précédente. Sel PBKDF2 explicitement fixé pour compatibilité OpenSSL 3.0/3.1 et 3.2+.

Le modèle `filter-lab-scheduled-private-state.yml` n'est pas un workflow actif.
L'environnement GitHub **filter-lab-state** est créé dans Pépouz’
(public), restreint à la branche main uniquement, sans
approbation récurrente. Conserver les deux secrets dans cet environnement
(et non au niveau global du dépôt), et placer l'identifiant du brouillon dans
sa variable. La variable d'activation de dépôt doit être définie à true par le
propriétaire après recette. Ne remplacer le workflow planifié que par un modèle
référant un commit effectivement qualifié. Ne pas installer le modèle avant
provisionnement : le workflow public courant reste opérationnel.

## Pré-recette sans ordinateur
Le jeton d'environnement PEPOUZ_STATE_TOKEN a été confirmé présent le
19/12/2026, sans lecture de sa valeur. La clé reste à confirmer.
Le modèle inactif `filter-lab-state-preflight.yml` permet au PO de lancer un
contrôle manuel depuis le navigateur, **après autorisation distincte** de
son installation sur main. Il est séparé du cycle planifié : aucun changement
de planification, de filtre, ni activation du stockage.
Le script refuse les autres dépôts, refs, événements et chemins de workflow,
contrôle les variables de secrets sans les afficher, épingle le brouillon
privé et exige deux inventaires vides consécutifs. Le transport refuse toute
méthode autre que GET. Aucun téléchargement de sauvegarde existante, aucun
upload, aucun effacement, aucune publication. La clé est seulement vérifiée
syntaxiquement; sa génération aléatoire et sa conservation hors GitHub
restent à la charge du PO. Le précontrôle ne prouve ni l'écriture réelle ni
la restauration, qui exigent des recettes distinctes.
Le workflow ne doit jamais être installé avant remplacement du placeholder
par le SHA complet d'un commit qualifié; ses secrets ne sont accessibles
qu'à son étape dédiée, dans l'environnement main déjà restreint.

Premier précontrôle réel (50436312251) : refus générique, sans écriture.
Les deux secrets apparaissent masqués dans les logs ; aucune valeur n'a été
lue. La nouvelle version fournit exclusivement des codes de refus fermés,
distinguant contexte, présence/format, accès dépôt/brouillon/inventaire,
identité et inventaire non vide. Aucun message d'exception ni secret ne sort.

Second précontrôle réel (50436641443) : REPOSITORY_READ. Format et présence
des deux secrets acceptés, mais pas de preuve que le jeton enregistré
fonctionne. Le jeton créé est limité au dépôt dédié, Contents lecture/écriture
et Metadata lecture, valable jusqu'au 19/03/2027. Le diagnostic HTTP distingue
401, 403, 404, 429, autre et erreur réseau, sans exposer de corps ou URL.

Troisième précontrôle : HTTP 401. Rotation du jeton par le PO, remplacement
du secret d'environnement, quatrième précontrôle 50475942283 réussi
(EMPTY_READ_ONLY). L'accès au brouillon privé et format de clé sont vérifiés;
aucune preuve d'écriture à ce stade. Le nouveau modèle planifié maintient
la revue publique quand PEPOUZ_REMOTE_STATE_ENABLED est absent/false.
Sur main, mode manuel bootstrap (interdit après activation), puis qualify
(ancre automatique et nouvelle lecture) et recover (slot/digest explicites)
sont possibles sans activer la planification privée. Le mode normal respecte
la variable; une fois les preuves réelles admises, true active le stockage
automatique sur la cadence existante. Les secrets ne sont transmis qu'à
l'étape privée; le checkpoint n'est produit qu'après succès de cette étape.

## Mise en service technique de la mémoire — 19/12/2026
CI30 réussie, 525 tests. Amorçage réel réussi : 50476305004;
checkpoint 17305112109. Recette ancrée suivante réussie : 50476454244,
checkpoint 17305475758, statut REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED,
slot 83225, 7839318 octets chiffrés, ancre indépendante vérifiée.
Brouillon privé toujours non publié, un asset vérifié. Variable de dépôt
PEPOUZ_REMOTE_STATE_ENABLED=true créée et vérifiée après les recettes.
La cadence publique de six heures est conservée et inclut désormais la
mémoire privée. La prochaine génération distincte et la rétention réelle
restent à constater à échéance; les tests simulés ne les remplacent pas.
Jeton à renouveler avant le 19/03/2027, sans changer la clé. Aucun filtre
admis, signé ou publié. Aucun secret enregistré dans ce document.
