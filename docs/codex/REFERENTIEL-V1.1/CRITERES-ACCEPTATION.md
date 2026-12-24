# Critères d’acceptation — V1.0 validée

## Portes impératives
100 % des règles admises avec provenance documentée ; 100 % des sources admises avec droits vérifiés ; zéro règle invalide admise, conflit PSL non résolu, faux positif critique connu, règle ambiguë admise sans justification, échec des tests obligatoires, secret privé dans un artefact, liste officielle non signée ou donnée de navigation collectée. Ces zéros portent sur le périmètre audité et ne garantissent pas l’absence universelle d’erreurs.

## Mesures statistiques validées
| Indicateur | Ads | Security |
|---|---:|---:|
| Précision TP/(TP+FP) | ≥99 % | ≥99,9 % |
| Taux de faux positifs FP/(FP+TN) | ≤0,1 % | ≤0,01 % |
| Rappel TP/(TP+FN) | ≥90 % | ≥95 % |

Corpus indépendants, documentés, représentatifs, étiquetés, suffisamment grands ; tailles et matrices de confusion par famille, dates, catégories, provenance et limites de représentativité. Séparer développement et validation, éviter domaines apparentés et sources recopiées ; tenir compte des groupes d’opérateurs. Popularité ≠ légitimité. Précision dépend de la prévalence ; ne pas extrapoler une précision mesurée sur corpus artificiellement équilibré au trafic réel. Rapporter intervalles de confiance ; méthode proposée : intervalle binomial exact unilatéral à 95 % quand indépendance plausible, sinon méthode adaptée aux groupes. Pour zéro FP, borne supérieure 1−0,05^(1/n) ; environ 30 000 observations indépendantes sans FP pour étayer 0,01 %, environ 3 000 pour 0,1 %. Un dénominateur nul = non mesurable. Proposition d’application prudente : borne supérieure pour FPR, inférieure pour précision/rappel ; si preuve insuffisante ne pas déclarer seuil démontré. Les seuils restent validés, le protocole détaillé et la représentativité doivent être confirmés avant recette ; aucune admission par défaut.

## Capacités et performances
Ads ≤100 000 entrées, Security ≤150 000 entrées, chacun ≤4 Mio ; aucun écrêtage. Ce sont les plafonds de distribution 21f70, pas les limites internes Java. APK universel <5 Mio, PSS repos <50 Mio et actif <80 Mio, surcoût DNS médian <50 ms et extrêmes mesurés, batterie <2 points/24 h dans conditions comparables, reprise <10 s repère historique ; A18 reste applicable, dépassement justifié soumis au PO. Les tests hôte ne prouvent pas les performances Android.

## Cadence et fraîcheur
Préparation Security toutes les 6 h UTC ; Ads toutes les 24 h UTC ; correctifs urgents hors cadence. Android vérifie les deux familles environ toutes les 6 h et télécharge si changement. Signature initiale hors ligne par opérateur : distinguer préparation, signature, publication et livraison ; documenter les retards, continuité et suppléance avant exploitation. Aucun passage à la signature connectée sans accord. Fenêtre restante maximale des manifestes : 7 jours selon protocole existant, pas de prolongation de même séquence ni de preuves obsolètes. Les échéances de réévaluation sont : phishing/smishing, distribution malware, commande botnet 24 h ; escroqueries/fausses mises à jour 48 h ; régies/SDK et traqueurs publicitaires 30 jours ; réattribution/compromission dès détection. Échéance de réévaluation ≠ suppression automatique ; conserver seulement preuves valides selon politique documentée. Ne pas renouveler artificiellement les preuves. Les autres catégories exigent une règle documentée avant admission.

## Signature et distribution
Réutiliser le protocole 21f73 : deux clés RSA distinctes, clés privées hors ligne, approbation indépendante des ancres publiques DER, deux corps et deux manifestes sur quatre routes HTTPS fixes, sans redirection ; vérifier taille, empreinte, famille, signature, expiration, plancher, cache et renouvellement. Qualification sur deux réseaux indépendants ; ne pas changer bootstrap tant que l’autorisation et les preuves manquent. Correctif à nouvelle séquence ; rotation/révocation avec plancher conservé et confiance indépendante. Aucune clé privée dans dépôt, serveur, APK ou chat.

## Sécurité, incidents et coûts
Source indisponible : données encore valides seulement, reprise bornée. Droits incompatibles : suspendre/reconstruire. Variation anormale : quarantaine. Signature ou contenu invalide : rejet. Expiration : dégradation explicite, maintien des autres protections valides, récupération. Compromission : suspendre et révoquer. Échec qualité : pas de publication. Coût cible 0 €, plafond 10 €/mois après autorisation ; aucune dépense implicite. Rapports TXT/CSV/JSON/ZIP avec empreintes, état, dates, règles rejetées et motifs, sources, variations, résultats statistiques, anomalies et coûts. Journaux sans navigation utilisateur.

## Preuves
Chaque résultat doit identifier version, SHA ou empreinte, entrées, paramètres, commandes, environnement, date, résultats bruts et limites. Pas de preuve = non qualifié. Les tests historiques ne sont pas de nouveaux tests. Voir les 100 critères individuels de la matrice.
