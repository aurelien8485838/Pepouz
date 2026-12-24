# Pépouz’ — Lot 20c1 : cache DNS, allocation sans diagnostics

## Base et changement
SHA-256 des trois livrables 20b2 vérifiés ; 448 fichiers de base. Distant confirmé 475eb98d5fbdeff6102dc765028e241594ee89ff, arbre 12824b1d3810867afb10f92a4fb0206cb23ec67a ; aucun push. CI précédente 19o2 seulement, artefacts détaillés non réinspectés.

DnsCache.get : sur absence de clé et diagnostics null, ne plus appeler eligibleQuestion uniquement pour classer un compteur inexistant. Retour null identique ; admission put, validation, exactitude de la clé, TTL, invalidation, diagnostics actifs et politique de filtrage inchangés. CacheHitAllocationTest compare les réponses avec et sans diagnostics sur 20 000 entrées déterministes, valides ou altérées, sans changement des tests historiques.

## Mesures
OpenJDK 21.0.12.1, compilation release 17, benchmark-cache-mixed.sh, heap 128 Mio, 60 % hits / 25 % absences / 15 % EDNS, 200 000 opérations/thread/passage, trois chauffes et cinq mesures, médiane. Ancien puis nouveau exécutés séquentiellement. Premier essai parallèle conservé au journal mais non utilisé pour les conclusions.

| Threads | Diagnostics | Avant ns/op | Après ns/op | Avant octets/op | Après octets/op |
|---|---|---:|---:|---:|---:|
| 1 | non | 76,27 | 57,87 | 86 | 54 |
| 4 | non | 104,27 | 101,62 | 74 | 54 |
| 1 | oui | 80,06 | 95,34 | 74 | 74 |
| 4 | oui | 130,01 | 109,50 | 86 | 74 |

La classification avec diagnostics est inchangée. Variations JIT/ordonnancement visibles ; aucune conclusion robuste sur la latence. DnsVpn rattache les diagnostics au résolveur de production, donc pas de gain revendiqué sur le VPN réel. Les allocations cumulées ne sont pas la PSS ni une mesure batterie. Le lot 20c reste ouvert : examiner le chemin de production, profiler sur Android et comparer à conditions identiques. Ne pas désactiver les diagnostics pour obtenir un meilleur score.

## Validation
Suite JVM complète code 0, dont Cache exact-hit differential 20 003 assertions et 20 000 comparaisons supplémentaires ; 254 tests Python (94 UI, 34 confidentialité), branding 29 ressources et 47 XML, supply-chain réussis. Pas de SDK/Gradle/Cargo/ADB disponibles ; pas de nouvelle compilation Android/Rust/Lint ou mesure physique. Version 1.9.6/35, publication verrouillée, aucune nouvelle permission/dépendance, aucun changement graphique. Patch global suivant différé.
