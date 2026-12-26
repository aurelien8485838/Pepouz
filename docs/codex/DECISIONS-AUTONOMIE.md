# Pépouz’ Filter Lab autonome — décisions du propriétaire, 26 décembre 2026, 2 h 37

| Sujet | Décision |
| --- | --- |
| Publication des listes | « Automatisation totale », après une période d’essai réussie |
| Règles anti-pub | Notre propre liste, alimentée par plusieurs sources ; AdAway n’est qu’une source |
| Menaces | DNS de sécurité, plus notre liste actualisée automatiquement |
| Adresse mixte (pub et fonctionnement) | L’utilisateur choisit ; désactivé au départ |

## Proposé par l’agent, accord attendu

- Aucune signature périodique. La clé racine reste hors ligne et ne sert qu’à arrêter ou remplacer la clé de publication.
- Limites vérifiées par l’application elle-même : taille, part de changement, noms intouchables embarqués.
- Une liste ancienne reste utilisée au lieu de s’arrêter.
- Plus de jeton GitHub à renouveler : état tenu avec le jeton propre à chaque exécution. À démontrer.
- Liste de menaces : nouvelle clé Security déléguée et limitée, chiffrée dans GitHub. **Change la règle « clé Security strictement hors cloud » : accord spécifique requis.** La clé Security réservée actuelle ne bouge pas.
- Droits de chaque source à vérifier avant tout usage.
- Textes du réglage à soumettre avant codage.

Rien n’est codé ni activé à ce stade.

## Étape 1 — essai à blanc, premiers passages (26 décembre 2026)

Accord « GO étape 1 » du 26 décembre, 2 h 44. Code : `filter-lab/trial/`, branche `codex/essai-autonome`. Aucun secret, aucune signature, aucune publication.

Passage 1 (51880367529) et passage 2 (51886235793, observation enrichie) :
- Anti-pub : la liste du jour est identique à celle en ligne (5 354 règles). La machine seule propose 7 puis 13 ajouts ; un des 13 était **www.google.fr**, d’autres touchaient des hôtes de X, HubSpot et TF1. Règle ajoutée : aucun hôte d’un site connu, aucun nom qu’aucune liste témoin ne bloque ; le reste attend une personne. Abaisser le seuil ferait tomber YouTube : la visite ne suffit pas à trouver seule les quelque 95 publicités encore manquées. 657 noms d’AdAway ne répondent plus (retrait après trois jours différents ; le passage 3, le même jour, en retirait 652 d’un coup : corrigé).
- Passage 3 (51892200800), avec ces protections : 1 ajout (`ca.alketech.eu`), 28 noms mis en attente d’une personne, dont www.google.fr.
- Casse : 149 sites ouverts deux fois au passage 1, 2 écarts, aucun reproduit de façon stable après deux répétitions.
- Casse, passage 2 : 144 sites, 2 écarts (BlaBlaCar, Cdiscount), tous deux des refus 403 opposés au robot avant tout blocage ; ce cas n’est plus compté comme une casse.
- Menaces, grandes listes : les noms présents dans deux sources sont déjà bloqués à 88 % par le DNS Cloudflare Security de l’application. Inutile de les embarquer.
- Menaces fraîches (60 jours) : 164 noms, 3,4 Ko. Faux sites français (détection maison sur les listes publiques de l’Afnic) : 37 vivants sur 89, dont 91,9 % passent les deux DNS ; menaces de PhishDestroy : 75 % passent les deux.
- Contrôle sur les noms non vus pendant l’écriture des règles françaises : 33 de nos 36 alertes figurent aussi chez Red Flag Domains (vérifié à la main par son auteur) ; nous trouvons 28 des 82 imitations de services relevées par ce témoin.

Limites : deux passages le même jour ; aucun essai sur téléphone ; un nom fraîchement déposé peut appartenir à la vraie marque.
- Passage 4 (51899548294, code épinglé `1a66aab`) : 1 ajout, 0 retrait, 30 noms en attente ; 148 sites comparés, 2 écarts, aucun reproduit.
- 26 décembre 2026, 8 h 43 : accord du propriétaire, demande n° 11 fusionnée dans `main` (`f7503bf`). Essai quotidien à 3 h 23 UTC, sans clé ni publication. La mémoire de `main` repart de zéro : premiers retraits de règles mortes au plus tôt après trois jours différents.

## Étape 4 — préparée sans clé ni publication (26 décembre 2026, « Achève Filter Lab avant »)

- `filter-lab/lists/` : choix, limites, signature, envoi et relecture de la liste de menaces. Répété en CI avec une clé jetable : 168 noms, 3 525 octets.
- Hébergement prévu : projet Cloudflare Pages séparé et gratuit `pepouz-listes`, pour qu’une panne ne touche jamais la liste anti-pub actuelle.
- Publicité automatique (étape 3) : même programme. Seule une liste essayée le jour même sur au moins 100 sites, sans casse reproduite, peut être signée ; sinon celle de la veille est gardée. Le propriétaire signe un seul mandat ouvert, trois ans, au lieu d’un tous les 80 jours.
- Un mauvais jour (source absente, trop de nouveautés, service essentiel touché) : la liste de la veille est resignée, le propriétaire est prévenu par GitHub.
- Retirer un site signalé à tort : une ligne dans `retirer.txt`, moins d’un jour.
- `workflow.yml.example` : **non installé**. Accords spécifiques requis : clé Security déléguée chiffrée dans GitHub, création du projet, publication automatique.

## Mise en service (26 décembre 2026)

Accord du propriétaire à 15 h 22 : clé des menaces chiffrée dans GitHub, projet Cloudflare gratuit `pepouz-listes`, publication automatique des deux listes. Demande n° 12 fusionnée (`a990cb3`). Secrets ajoutés par lui à 16 h 14.

- Première publication (51966552941) : menaces génération 1, 178 noms ; anti-pub génération 1001, 5 354 règles ; publiées et relues. Exécution marquée en échec pour une seule raison : aucun essai des sites n’était encore terminé.
- Passage ordinaire suivant (51975506331), après l’essai du jour 51965565024 : réussi, menaces génération 2, 182 noms ; anti-pub inchangée.
- Correction prête, pas encore dans `main` : une nuit sans essai n’alerte plus ; une casse constatée alerte toujours. Répétition 51967182881 réussie.
- Aucune version publiée de l’application ne lit encore ces listes.
