# Pépouz’ Filter Lab — contre-audit avant admission, 19 décembre 2026

Base distante exacte : codex/filter-lab-final, CI23
047c706c18fdf671b7f103fb73466b04aa8a7d02, run 50429471478 réussi.
La planification publique main demeure épinglée à CI23 ; seule la branche de
qualification est autorisée par le PO pour ce lot. Aucune fusion, publication,
nouvelle signature de production, activation de stockage ou dépense autorisée.

## Verdict

NON ABOUTI À 100 %. Voir le TSV des 100 exigences, qui conserve les identifiants
historiques : T (preuve technique, pas certification opérationnelle) 39 ;
P (preuve partielle) 53 ; E (preuve externe/indépendante manquante) 4 ;
N (fonction de recherche avancée non démontrée) 3 ; R (accord final du PO) 1.
Ces comptes ne sont **pas un pourcentage d'avancement**. La simplification
V1.2 prévaut en cas de contradiction : Security DNS par deux résolveurs
qualifiés requis, liste locale Security facultative ; seuils statistiques
objectifs documentés ; découverte avancée et heuristiques non bloquantes.
Ne pas confondre statut T et exigence opérationnelle définitivement satisfaite.

## Corrections effectives

- Refus des fichiers AdGuard dont le corps HTTP est non vide mais qui ne
  fournissent aucune règle de blocage interprétable dans l'une des deux
  sources, en revue et en découverte. Pas de nouvelle population ni de
  faux rapport valide.
- Avant retrait de la population mémorisée : comparaison par famille et portée,
  dans la transaction SQLite ; si perte simultanée d'au moins 1000 entrées et
  d'au moins 50 %, rollback complet. Un accroissement d'une autre cohorte ne
  masque pas l'effondrement. Seuil conservateur de surveillance, non calibré
  statistiquement. Reprise au prochain cycle complet non anormal ; si le
  changement est réel et durable, revue opérateur avant nouvelle référence.
  Aucune perte de l'historique pour forcer la reprise. Rapport public limité
  au code POPULATION_COLLAPSE, aucune donnée individuelle.
- Porte qualité et porte opérationnelle V1.2 : perte d'un blocage positif
  actuel antérieurement obtenu sur le corpus indépendant = refus du candidat,
  même si les bornes statistiques globales passent. Une correction des faux
  positifs reste possible sans perte d'un positif validé ; le corps n'est
  jamais signé ou publié par ce mécanisme.
- Stockage distant : au-delà de privé/non forké/brouillon non publié, refus
  d'un dépôt Pages actif, archivé ou désactivé. Pas de privilège supplémentaire.
  Le provisionneur précédent est inclus et testé, mais pas exécuté en CI.
- Aucun changement Android, aucun élargissement de portée DNS, aucune
  promotion des candidats heuristiques C0/C1.

## Preuves

506 tests qualification locaux (367 laboratoire + 16 provisionnement + 16
cycle de vie + 19 état chiffré + 22 découverte + 11 cycle + 19 revue AdGuard +
12 évolution + 7 popularité + 5 évaluation + 6 moniteur G3 + 6 acquisition).
32 tests politique CI et 9 supply-chain supplémentaires ; contrôles branding
et politique source réussis sur la copie de travail. Les blobs modifiés ont
été vérifiés à CI23. Résultats locaux sur copie précédente avec modifications
superposées ; une nouvelle CI de l'arbre exact est indispensable.
Essai synthétique hors réseau : 160000 lignes, 7021942 octets chiffrés,
8,29 s mise à jour + empaquetage + restauration, RSS max processus Python
86560 Kio (~84,5 Mio). Un seul essai, hors processus OpenSSL et sans API
GitHub : ne démontre ni performance Android ni temps de cycle réel complet.

## Portes restantes, par ordre opérationnel

1. Créer le dépôt privé gratuit, configurer uniquement les autorisations
   requises et les deux secrets hors conversation selon le protocole prévu.
   Démontrer amorçage et deuxième cycle de mémoire chiffrée avec restauration,
   puis exécution planifiée ; conserver ancre indépendante et procédure incident.
2. Préparer le renouvellement Ads G4 avant expiration G3 le 1 janvier 2027
   à 08:20:48 Paris. Signature locale et accord de déploiement distinct.
   Ne pas automatiser l'accès à la clé privée ni publier sans autorisation.
3. AdGuard : mesurer apport indépendant, résoudre les exceptions pertinentes,
   établir les droits de modification/redistribution et les attributions.
   Un filtre tiers gratuit n'est pas automatiquement redistribuable.
4. Jeu de validation réellement indépendant avec domaines légitimes et positifs
   documentés, récent et représentatif. Mesurer FP/FN/précision/rappel avec
   effectifs, limites et intervalles ; le classement de popularité et la
   concordance AdGuard ne remplacent pas ce corpus. Ne pas fabriquer les
   étiquettes. Aucune règle C0/C1 n'est admise.
5. Qualification Windows/Linux, cycles réels, coûts/quotas, récupération,
   maintenabilité. Validation écrite finale PO avant diffusion. Analyse de
   sites, SDK et trafic uniquement en laboratoire autorisé, non bloquante
   pour V1.2 ; ne pas prétendre avoir découvert des domaines inconnus de
   toutes les sources amont. Security locale reste facultative ; ne pas
   confondre la protection H4 et une liste Cyber signée locale.

La CI ne constitue pas une attestation des droits, des faux positifs réels
ou de la présence du dépôt privé. Aucun de ces écarts ne doit être fermé
artificiellement pour obtenir 100 %.
