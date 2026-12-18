# Filter Lab — mémoire privée, stockage gratuit (18/12/2026)

Le dépôt Android/Pépouze reste public. Le dépôt distinct prévu est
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

## Configuration future (non activée)
1. Créer le dépôt privé et le brouillon. Confirmer le plan gratuit; aucun
   workflow n'est nécessaire dans ce dépôt.
2. Préparer localement une clé aléatoire indépendante de 32 octets (hexadécimal),
   un jeton GitHub fine-grained limité au dépôt dédié, Contents lecture/écriture,
   et l'identifiant numérique du brouillon. Ne jamais communiquer les clés,
   les jetons ou leur contenu dans une conversation.
3. Injecter ces valeurs par un mécanisme de secrets approuvé par le propriétaire :
   `PEPOUZ_FILTER_STATE_KEY`, `PEPOUZ_STATE_TOKEN`, `PEPOUZ_STATE_RELEASE_ID`.
   Conserver la clé de chiffrement hors ligne : sa perte rend l'historique illisible.
4. Recette réelle : amorçage explicite `--remote-state --state-minimum-slot 0
   --state-bootstrap` avec les options habituelles, puis exécution suivante
   `--remote-state --state-minimum-slot N` où N est le dernier slot confirmé
   indépendamment. Ne pas réamorcer en cas de perte d'accès ou d'intégrité.
5. Avant activation automatique: intégrer un ancrage indépendant durable des
   générations, tester l'API réelle, configurer le seul rédacteur et vérifier
   la confidentialité des rapports. Un plancher manuel n'est pas une preuve
   indépendante de non-retour arrière. Pas de signature ni de distribution.

Les limites de GitHub Free sont susceptibles de changer; aucun passage payant
automatique n'est prévu. Ne jamais lancer d'Actions dans le dépôt d'état.
