# Pépouz’ Filter Lab — préparation opérationnelle du stockage privé (19 décembre 2026)

Base distante vérifiée : codex/filter-lab-final, 047c706c18fdf671b7f103fb73466b04aa8a7d02.
CI23, run 50429471478, job review 155599034954, succès sur toutes les étapes.
main référence ce commit pour la planification toutes les six heures. Le dépôt
d'état distinct n'est pas accessible (HTTP 404 via le connecteur). Aucun accès
GitHub CLI ou session navigateur authentifiée n'est disponible ici.

## Procédure opérateur (Windows ou Linux)

Avec Python 3.11+ et GitHub CLI officiel déjà installé, ouvrir un terminal dans
la racine des sources (ou du ZIP des changements). Exécuter :

```powershell
gh auth login --hostname github.com
python scripts/provision-filter-lab-state.py
```

La connexion utilise la procédure officielle de GitHub CLI. Ne jamais copier
le jeton, le mot de passe ou la clé dans une conversation. Le mode par défaut
est entièrement en lecture seule. Si le résultat est CREATE_REQUIRED ou
SETUP_REQUIRED, et seulement pour créer le stockage gratuit déjà approuvé :

```powershell
python scripts/provision-filter-lab-state.py --apply
```

L'outil exige le compte propriétaire, un plan Free attesté par l'API, un dépôt
privé dédié non forké, sans Pages, et un README unique. Il crée le dépôt si
absent, désactive uniquement ses Actions, puis prépare un unique brouillon
non publié et vide. Il revérifie l'état via l'API. Une seconde exécution après
succès est sans écriture. Aucun changement de facturation, aucun secret,
aucune activation, aucun filtre, aucune modification du dépôt Pépouz’.
Ne pas effectuer d'autre opération en parallèle dans ce dépôt.

Le résultat attendu est READY_EMPTY et un identifiant numérique release_id.
Si une opération échoue, effectuer d'abord une vérification en lecture seule,
sans supposer que la mutation précédente n'a pas eu lieu. Un GitHub 404 ne
prouve pas une absence de dépôt; une création en conflit est refusée, jamais
remplacée. Un dépôt préexistant ne sera accepté que s'il correspond strictement
au format dédié (description exacte : Pepouz Pépouz’ Filter Lab - private encrypted state only).
Un brouillon contenant déjà des sauvegardes déclenche un refus, non une remise
à zéro. Si GitHub ne fournit pas le plan Free dans /user, vérifier la situation
manuellement — ne pas neutraliser le contrôle.

## Activation distincte

Voir FILTER-LAB-PRIVATE-STATE-20261218.md pour générer et conserver hors ligne la
clé, créer un jeton fine-grained limité au dépôt dédié, configurer l'environnement
filter-lab-state restreint à main, puis effectuer un amorçage explicite et un
second cycle. Le modèle planifié demeure inactif : aucune installation avant
qualification et autorisation. La mémoire distante et la récupération réelle
ne sont pas démontrées par ce provisionneur.

## Contrôles

16 nouveaux tests hors ligne (API simulée, création, idempotence, reprise,
contrôle du compte et du plan, absence de Pages, refus de mémoire existante,
réponse HTTP incohérente, échec de désactivation et vérification après création).
Intégration des tests au workflow de qualification et au modèle privé inactif.
L'outil de provisionnement n'est jamais exécuté en CI : seulement ses tests.
Exécution réelle non effectuée faute d'authentification GitHub. Pas de push,
publication, déploiement, nouvelle dépendance Android ni modification APK.

Contre-vérifications locales sur la copie précédente (six blobs exactement
identiques à CI23 pour le cycle, le stockage et leurs tests) : 17 tests de
stockage, 14 de cycle de vie, 11 d'acquisition, 364 tests de laboratoire.
Les quatre contrôles Python du dépôt réussissent sur cette copie de travail
historique, non sur une nouvelle CI de l'ensemble du dépôt. Le patch est
appliqué à blanc sur les trois fichiers d'origine dont les SHA Git ont été
vérifiés contre CI23. Aucune recette Android ni réseau réelle nouvelle.
