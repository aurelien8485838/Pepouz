# Audit 21f142 — J2 : allocations du cache DNS

Base 21f141 : archive et patch SHA-256 conformes. Git temporaire reconstruit depuis le ZIP (833 fichiers, commit local a84a933711dfcb1cb18c8ee269a39df7d5bddbe1, pas un SHA distant). `git ls-remote` a échoué (résolution DNS github.com) ; aucun push ni changement distant. Référentiel V1.1 inchangé.

## Modification
DnsCache réutilise une clé de recherche confinée au moniteur synchronized, jamais insérée dans la map. Le tableau emprunté et son hash sont effacés dans finally avant le callback horloge ou les compteurs. Les clés enregistrées conservent leur copie propre et ne sont jamais mutées. À l'expiration, une clé temporaire distincte est reconstruite pour l'éviction. Pas de changement de TTL, validation d'enveloppe, politique de filtrage, capacité, format signé, télémétrie, permission ou dépendance. Deux contrôles de non-rétention par réflexion ajoutés au test différentiel historique (hit et miss). Aucun autre changement Android.

## Mesures comparatives
OpenJDK 21.0.12.1, javac --release 17, heap 128 Mio, trois chauffes et cinq mesures par JVM, 200000 opérations par travailleur et mesure, mélange synthétique 60% hits, 25% absences, 15% EDNS, sans réseau. `bash scripts/benchmark-cache-compare.sh /tmp/p142base /tmp/p142 3` : compilation séparée et ordre alterné. Une campagne initiale chevauchait la suite JVM : preuve brute conservée, non utilisée pour la conclusion temporelle. Nouvelle campagne après fin des autres tests : code 0, 24 JVM, médiane des trois médianes.

| Travailleurs | Compteurs locaux | Base ns/op | Candidate ns/op | Variation | Base octets/op | Candidate octets/op |
|---|---|---:|---:|---:|---:|---:|
| 1 | non | 63,41 | 63,89 | +0,8% | 54,00 | 33,60 |
| 1 | oui | 77,13 | 79,91 | +3,6% | 54,00 | 33,60 |
| 4 | non | 107,36 | 106,43 | -0,9% | 54,00 | 33,60 |
| 4 | oui | 124,27 | 133,27 | +7,2% | 54,00 | 33,60 |

-37,8% d'octets alloués par opération sur ce mélange uniquement. Temps muraux par opération et non temps CPU ni latence DNS de bout en bout. Variabilité notable, aucune preuve statistique de gain CPU, PSS ou batterie. Décision provisoire : conserver la candidate pour qualification Android comparative ; ne pas déclarer la performance validée. Revenir au comportement 21f141 si la recette montre une régression incompatible avec le contrat. Les traces brutes sont fournies séparément.

## Contrôles
`bash scripts/test.sh` code 0, CacheHitAllocationTest 40005 assertions, CacheTelemetryTest 10023 assertions, CacheMixedTest 120000 recherches concurrentes + expirations/saturation. `python3 scripts/test-ci-checks.py` 23/23, `python3 scripts/test-supply-chain.py` 9/9, branding et contrôle supply-chain conformes. JDK hôte uniquement ; pas de nouvelle exécution Pépouz’ Filter Lab (inchangé), pas de Rust/JNI/Android/Lint/RustSec, test physique ou Windows natif. Aucun APK produit. Aucun changement contractuel, aucune admission de source, aucune publication, dépense ou signature officielle. J2 ouvert : qualification sources et H4/H5, build réel et contre-audit restent requis.
