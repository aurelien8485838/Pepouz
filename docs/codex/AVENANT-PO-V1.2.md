# Avenant PO V1.2 — 8 décembre 2026
Autorisation explicite du PO : modifier les exigences pour améliorer le produit et accélérer le développement. Cet avenant prévaut sur V1.0/V1.1 en cas de conflit. Conserver les identifiants historiques et tracer les écarts ; ne pas prétendre avoir satisfait une exigence remplacée.

## Produit minimal utile
Protection DNS Ads et Security, automatique, gratuite, sans compte, sans télémétrie, sans MITM, UI V2.8 simple. Pas de promesse de protection totale. Conserver signature des mises à jour, contrôle d'intégrité, exceptions, récupération, confidentialité et tests de sécurité. Pas de publication ni dépense ni fusion main implicitement autorisée.

## Simplifications
- FL : une source primaire juridiquement exploitable, maintenue et revue peut suffire à une règle locale ; double provenance devient un renforcement facultatif. Ne pas modifier artificiellement C3 : créer un statut distinct de confiance opérationnelle, avec droits, portée DNS, fraîcheur, exceptions et revue obligatoires. Tant que le nouveau gate n'est pas implémenté et testé, ancien gate reste actif.
- H4 : deux fournisseurs de résolution sécurisée qualifiés et indépendants sont obligatoires dès la première version (précision explicite du PO du 8 décembre 2026, prévalant sur la simplification antérieure). En panne, état dégradé explicite et maintien du filtrage local ; aucun repli silencieux non filtré. Vérifier comportement effectif avant admission.
- H5 : heuristiques expérimentales non bloquantes par défaut ; activation uniquement après validation spécifique. Pas de dépendance de la sortie à un corpus irréalisable.
- Statistiques : anciens seuils restent objectifs de qualité, non portes absolues. Mesurer sur corpus documenté, séparé du développement, publier effectifs, erreurs, limites et intervalles si le plan le permet. Ne pas revendiquer des taux non démontrés. Régression critique ou blocage de service essentiel connu interdit.
- Renouvellement : cadence adaptée aux sources, retrait et expiration sûrs ; démontrer au moins deux cycles réels et récupération en recette. Pas d'obligation de construire une usine de découverte propriétaire avant sortie.
## Portes
J2 : au moins une liste Ads et une liste Security utilisables légalement, ou Security assuré par résolveur qualifié avec liste locale explicitement facultative ; preuve réelle de blocage et non-blocage sur cas documentés, mise à jour et récupération, CI exacte verte et APK recette. Les preuves synthétiques seules ne suffisent pas. J3 : recette physique et infrastructure officielle selon autorisations ; J4 : nettoyage, audit des écarts et livraison finale. Pas de clôture automatique par cet avenant.


## Répartition ultérieure
Voir AVENANT-PO-V1.3.md pour les seules portes transférées de J2 vers J3. Toutes les exigences de production restent bloquantes avant diffusion.
