# Pépouz’ Filter Lab — qualification des exceptions et des conflits (18 décembre 2026)

Base 8ec35f2d1edd7ecb736b302069fe9023e8261e5c, Pépouz’ Filter Lab CI13 50389653431 réussie, artefact 17267828616 SHA256 29f46ea5766de2bc4adadf417041e3e1f49f6e57c98ec2fda6a6ce095bb0bb2e. Corpus G3 inchangé (6538 noms exacts), 622 ajouts en revue, 7160 noms/164030 octets, aucune admission. HTTPS G3 vérifié.

## Corrections
- Reconnaître uniquement des hôtes ASCII canoniques et délimités dans les exceptions à ancre domaine (chemin/port) et URL HTTP(S) absolue. Ces exceptions protègent conservativement le nom ainsi que ses descendants et ancêtres pour la sélection : jamais de transformation en règle de blocage. Les autorités ambiguës, regex, jokers non localisables et directives non résolues restent en revue globale.
- Comptabiliser séparément les désactivations non interprétées : aucun effet supposé sur les règles simples. Les règles désactivées simples conservent leur traitement antérieur. Référence syntaxique officielle : https://adguard.com/kb/general/ad-filtering/create-own-filters/ (règles de base, ancres, séparateur et badfilter). Adaptation conservatrice au DNS, non émulation complète des règles HTTP AdGuard.
- Audit sans export des noms : distinguer conflits exacts à la racine/descendants, antécédents (un ancêtre de l'exception n'est pas en lui-même un conflit d'une règle exacte), origine DNS/Mobile/les deux, exception/désactivation. Pour les ajouts directs, distinguer exclusions connues par racine, ancêtres, garde PSL et candidats qui passent les exclusions connues. Comparer les compteurs à la projection sélective et refuser en cas de divergence.
- Identifier si la projection utilise encore exactement les octets et l'attribution de la base revue G3 ; une acquisition modifiée n'est jamais présentée comme une base G3 inchangée.
- Aucun retrait de G3, aucune signature ou publication automatique, aucune décision de licence ni admission fondée sur ces seuls examens. Les exceptions non localisables, les conflits déjà présents, la provenance/licence et la qualification des faux positifs restent des portes distinctes.

## Contrôles locaux
364 tests du laboratoire, 18 AdGuard (5 nouveaux), 7 cycle (1 nouveau), 32 CI, 9 supply-chain, branding et politique source réussis. CI réelle de ce lot à constater. Aucun changement Android ; CI680 demeure le candidat APK privé.
