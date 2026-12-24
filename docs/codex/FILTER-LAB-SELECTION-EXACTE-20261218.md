# Pépouz’ Filter Lab — sélection incrémentale exacte AdGuard (18 décembre 2026)

Base 9b2b5e6cfcf64e11060f0324ee9be096e3c09f7d. CI Pépouz’ Filter Lab 12 réussie (50388609735, preuve 17267656972) : G3 HTTPS authentifiée, AdAway identique à 6538 règles, projection large AdGuard 209179 règles/4847287 octets, au-delà de 100000 règles et 4 Mio ; 226 exceptions non résolues, 113 conflits avec la base, aucune admission. Qualification G3 CI3 réussie. Aucun changement Android.

## Sélection de qualification uniquement
- Conserver tous les noms exacts de la base authentifiée ; vérifier la grammaire stricte de cette base.
- Ajouter en portée exacte uniquement les noms directement déclarés par les deux listes AdGuard, et les contrôles historiques publics déjà documentés directement déclarés par au moins une liste. Une relation parent/enfant ne compte pas comme corroboration. Les sources sont liées : aucun caractère indépendant n'est revendiqué.
- Écarter les exceptions/disabled des deux sources, leurs ancêtres et descendants, ainsi que les racines interdites par le contrôle PSL de référence. Les conflits historiques de la base sont signalés, jamais modifiés silencieusement.
- Les directives, exceptions non résolues et incompatibilités de licences bloquent toujours l'admission. Toutes les propositions restent en revue ; aucune signature, redistribution ou publication. Une validation indépendante des faux positifs demeure nécessaire.
- Plafond de revue de 2000 ajouts, volontairement prudent, distinct du plafond signé 100000 règles/4 Mio. En cas de dépassement, rapport de refus, aucun échantillonnage arbitraire. Reconstruire en mémoire seulement et vérifier la grammaire canonique exacte ; rapport des effectifs, octets et empreinte, sans export de corpus AdGuard.
- Les entrées mobiles directes sans confirmation DNS directe sont comptées séparément, sans admission automatique.

La collecte CI privée existante évalue automatiquement ce nouveau rapport sur les octets réels. Le moniteur de l'hébergement G3 reste indépendant. La qualification privée de ce lot ne rend pas les filtres aptes à être déployés et ne change pas le candidat APK CI680. Mesures CPU/PSS/batterie physiques restent ouvertes.

## Contrôles
364 tests du laboratoire, 13 tests AdGuard (dont six nouveaux), 6 cycle (dont test d'intégration avec les deux sources), 32 CI, 9 supply-chain, branding/politique source : réussis localement. CI privée à constater.
