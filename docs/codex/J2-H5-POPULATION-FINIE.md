# J2 H5 — alternative statistique à instruire, 2026-12-08

Statut : proposition non activée. Aucun changement de quality.py, des seuils, des attestations ou de l'admission.

## Diagnostic
La porte actuelle impose l'unicité de source_group, operator_group et domaine registrable dans la validation et la disjonction avec le développement. La source commune crée notamment un risque d'erreur d'étiquetage corrélée ; elle ne suffit pas à définir le plan de tirage. Ne jamais fabriquer de groupes.

## Alternative : inférence par randomisation sur population finie
Fixer une population finie et son unité (domaine registrable avec règle explicite de choix d'hôte), sa date, son périmètre et ses exclusions AVANT mesure. Geler candidat et cadre par SHA-256. Tirer uniformément sans remise par générateur vérifiable, graine indépendante obtenue après gel ; garder l'ordre et toutes les exclusions. Revue indépendante à l'aveugle de la décision du filtre, double revue des désaccords, étiquettes incertaines rapportées et bornées défavorablement. Pas de visite de domaines malveillants. La disjonction avec le développement demeure, y compris dépendances amont connues. Une source de cadre commune n'est pas une preuve indépendante d'étiquetage.

Pour chaque métrique définir son cadre propre : prédictions positives pour précision ; légitimes pour FPR ; positifs réels pour rappel. Le cadre des prédictions positives doit couvrir les règles suffixes et leur population cible ; un simple fichier de règles ne suffit pas. Si cadres étiquetés a priori, documenter exhaustivité et biais. Sinon utiliser un échantillon probabiliste général et les sous-échantillons conditionnels avec justification du plan. Pas d'équilibrage arbitraire pour annoncer la précision réelle.

Sous tirage aléatoire simple sans remise et labels fixes corrects, le nombre d'erreurs observées suit une hypergéométrique, sans hypothèse d'indépendance des labels individuels. Inverser le test unilatéral à 5 % pour borner le nombre d'erreurs dans le cadre. Les bornes ne couvrent ni erreurs systématiques de label, ni couverture imparfaite, ni évolution temporelle. Rapporter séparément ces risques. Les seuils restent Ads précision 99 %, FPR 0,1 %, rappel 90 % ; Security 99,9 %, 0,01 %, 95 %. Pas d'extrapolation au trafic réel hors cadre. Si l'objectif contractuel exige une généralisation, cette preuve seule ne suffit pas.

## Référence algorithmique
Pour zéro erreur parmi n tirages sur N unités, avec K erreurs dans la population, P(X=0)=C(N-K,n)/C(N,n). La borne supérieure entière est le plus grand K dont cette probabilité est >= 0,05 (convention conservatrice). Calcul exact par comparaison d'entiers 20*C(N-K,n)>=C(N,n), recherche binaire. Cas n=N : K=0. Pour x erreurs, inverser P(X<=x)=sum_j C(K,j)C(N-K,n-j)/C(N,n), comparaison entière au seuil 1/20. Prototype limité à 100 erreurs observées (sauf cas toutes erreurs, borne triviale 1), N<=200000 ; refus explicite au-delà. Tests exhaustifs sur petits cadres, pas de qualification opérationnelle. Pas de substitution d'un résultat descriptif à la porte actuelle.

## Acceptation
Revue indépendante du plan et de l'estimand, droits du cadre et des labels, justification couverture et absence de fuite, revue statistique et validation PO explicite avant modification du protocole contractuel. Si impossible, conserver la porte actuelle. Aucun corpus réel qualifié par cette note.
