# Audit 21f125 — J2 : réduction des recherches impossibles

Base locale 21f124 : empreintes du ZIP et patch conformes. Référence distante historique 446d920c16ceae4096880e4f516350065fdab3fe, CI75 ; non revérifiée cette intervention. Git temporaire local, non assimilable au dépôt distant.

## Modification
Chaque index compact mémorise les longueurs minimale et maximale réellement conservées après compression et exceptions. Une recherche de longueur hors intervalle est impossible et évite la recherche binaire ; le parcours des suffixes s'arrête lorsque la longueur est inférieure au minimum. Aucun changement de format, priorité, politique de blocage, permissions, dépendances ou interface. Deux champs int supplémentaires par Packed ; charge utile des tableaux inchangée (pas une mesure du heap total). Aucune nouvelle activation H4/H5.

## Preuves
- ExactAdvertisingIndexTest : 10 021 décisions, vérifications structurelles et annulation ; huit nouvelles décisions aux frontières et sur suffixes longs.
- FilterTest : 20 055 assertions ; CompactIndexTest : 110 023 assertions, incluant comparaisons différentielles historiques.
- Quatre commandes Python obligatoires : code 0, dont CI 15 tests.
- Suite scripts/test.sh lancée, interrompue par délai de 120 s ; pas de code final de succès, dernières suites observées AppPermissionCheckTest. Aucune qualification globale revendiquée.
- Microbenchmark tests/IndexLookupBenchmark.java, Java 17 cible de compilation, JVM hôte, SerialGC, Xms64m/Xmx256m, quatre processus ordre ancien/nouveau/nouveau/ancien, 3 tours d'échauffement puis 5 tours mesurés par processus, 240 000 recherches par tour. Données synthétiques 100 000 suffixes Ads, 150 000 suffixes Security, 6 540 règles exactes Ads, deux exceptions. Médianes des 10 mesures par variante : 897,705 ns/recherche ancienne, 344,05 nouvelle (−61,67 %, facteur 2,61). Somme des décisions identique (160000) par tour ; charge utile tableaux 7170628 octets identique. Ce scénario favorise les longueurs hors intervalle ; aucune généralisation à une liste réelle, au TUN, à la latence DNS, à la batterie ou au PSS Android. Benchmark hors APK.

## Limites / suite
Pas de build APK, test réseau, nouvelle qualification de sources ou corpus indépendants, ni vérification distante. Pas de push, dépense, déploiement, publication ou signature officielle. Réserve historique 21f110 maintenue. J1 clôturé ; J2 ouvert. Priorité qualification réelle et benchmarks représentatifs, puis chaîne de compilation et recette.
