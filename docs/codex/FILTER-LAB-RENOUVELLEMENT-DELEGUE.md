# Renouvellement à contenu constant — qualification

## Objectif
Réduire les interventions de l'exploitant sans mettre la racine hors ligne à disposition de la CI ni transformer une liste de recherche en règle de blocage. Cette voie ne concerne que les futurs profils à délégation signée ; G3 est actuellement épinglée directement. Ni signature officielle ni dépôt de fichiers sur l'hébergement n'est activé.

## Contrat
1. Le registre de confiance fournit une politique racine authentifiée, un checkpoint indépendant et les deux clés publiques distinctes. L'approbation séparée est signée hors ligne et épinglée indépendamment. Elle lie les droits examinés, la famille, la source, la clé déléguée, le corps exact, l'attribution, la PSL, le nombre maximal de générations et les dates.
2. Le worker reçoit le manifeste prédécesseur et son empreinte et séquence depuis un registre indépendant. Il vérifie la signature, le corps exact, la PSL et la fenêtre (Ads sept jours, Security un jour). Le corps modifié, le prédécesseur expiré, l'autorisation expirée ou la séquence épuisée nécessitent une nouvelle revue ; pas de repli sur des octets non signés.
3. `renewal_authorization.reserve` calcule l'expiration de façon déterministe (durée maximale Ads 30 j moins fenêtre 7 j ; Security 7 j moins fenêtre 1 j, plafonnée par le terme de l'autorisation et de la délégation). Le journal SQLite transactionnel ne conserve que des métadonnées et empreintes. Même requête après interruption = même séquence et mêmes octets canoniques. Un conflit est refusé. Ne jamais recréer le journal de production pour forcer une signature ; le registre externe reste obligatoire. La perte du journal et le changement simultané d'autorisation exigent une revue indépendante.
4. Le signataire délégué, distinct de la racine, pourra signer sous mandat d'exploitation séparé. Le journal de réservation ne constitue pas un mandat d'exploitation ; l'API renvoie explicitement signature et publication interdites.
5. `review_signed` revérifie l'autorisation, les paramètres réservés, la signature, le corps et la génération. Un reçu agrégé contient les empreintes des trois fichiers statiques.
6. `stage_snapshot` reconstitue une image statique complète en mémoire à partir de l'inventaire précédent épinglé indépendamment. Seul le manifeste de la famille renouvelée change ; corps, attribution, en-têtes et fichiers de l'autre famille restent identiques. Les fichiers inconnus, incomplets ou altérés sont refusés. Un profil Ads seul peut rester Ads seul ; un renouvellement Security exige le snapshot Ads. La fraîcheur du pair n'est pas attestée. L'hébergement de production et le passage atomique de la génération devront être qualifiés séparément sur un environnement privé avant leur activation.

## Vérification
`python -m unittest discover -s filter-lab/tests -p test_renewal_authorization.py`
génère trois clés RSA jetables dans un répertoire temporaire, signe une politique et une autorisation fictives, simule une signature déléguée et vérifie la rétention locale. Les clés et corps de test ne sortent pas du processus de recette. Cas refusés : preuve de droits absente, altération, erreur de famille, expiration, avance prématurée, séquence hors plage, ancien plan, divergence de réservation, mauvais résultat signé et altération des empreintes. Les familles sont indépendantes. Les tests de snapshot couvrent le renouvellement des deux familles en vérifiant la conservation exacte du pair, le profil Ads seul, l'inventaire tronqué, les fichiers inconnus et l'altération.

## Limites / conditions d'ouverture
- Aucun flux Security local approuvé n'est configuré dans le candidat actuel ; ses deux résolveurs protecteurs restent indépendants.
- La validité d'une autorisation ne suffit pas à démontrer l'actualité des menaces ou la qualité d'un corpus ; une alimentation nouvelle exige la qualification des preuves et des droits. Le renouvellement à contenu constant ne constitue pas une admission automatique de nouvelles règles.
- L'hôte doit garantir un checkpoint indépendant, une séquence monotone, une clé déléguée à durée limitée, des droits d'écriture limités au stockage prévu et un budget sans facturation. Une clé de signature officielle et la racine ne doivent jamais être copiées dans la CI.
- Aucun déploiement, accès à la mémoire privée, coût ou signature de production n'est effectué par cette étape.
