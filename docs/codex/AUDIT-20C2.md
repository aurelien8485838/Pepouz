# Pépouz’ — Lot 20c2 : dimensionnement des réponses UDP

## Changement
Base 20c1 : trois empreintes SHA-256 vérifiées, 449 fichiers. Dns.udpSize retourne la limite historique 512 avant de parser le nom quand le message ne peut pas contenir un unique OPT admissible (null, longueur <17, ANCOUNT/NSCOUNT non nuls ou ARCOUNT différent de 1). Les autres cas passent toujours par Dns.question et les contrôles OPT existants. Aucun assouplissement de validation, aucune modification du traitement TCP, de la politique DNS ou du MTU. DnsVpn.send utilise Dns.fitUdp, qui appelle udpSize ; optimisation sur le chemin UDP réel. Aucun changement de permission, dépendance, branding ou version 1.9.6/35.

## Mesures synthétiques
OpenJDK 21.0.12.1, javac --release 17, heap 128 Mio, un thread, 80 % DNS classique / 20 % EDNS, réponses courtes préconstruites, aucun réseau. Trois chauffes et cinq mesures d'un million d'opérations par exécution. Script reproductible scripts/benchmark-udp-fit.sh, argument facultatif chemin de l'ancien Dns.java. Exécutions séquentielles avant/après puis après/avant.

| Exécution | ns/op médiane | octets/op médiane |
|---|---:|---:|
| Avant 1 | 46.18 | 128.00 |
| Après 1 | 15.81 | 25.60 |
| Après 2 | 16.51 | 25.60 |
| Avant 2 | 47.27 | 128.00 |

Moyennes des médianes : 46.725 contre 16.16 ns/op (2.89x sur ce microbenchmark), 80 % d'allocations en moins. La proportion EDNS est synthétique, pas observée sur les clients. Pas de preuve de gain global de latence, PSS, batterie ou CPU Android ; le benchmark n'inclut ni réseau ni écriture TUN ni traitement complet du VPN.

## Validation
AuditDnsEnvelopeTest : 50 024 assertions réussies, dont 50 000 comparaisons déterministes avec l'algorithme précédent et un cas null supplémentaire. Suite JVM complète code 0 ; 254 tests Python, branding (29 ressources verrouillées, 47 XML), supply-chain réussis. Distant non revérifié pour ce lot, dernier commit connu 475eb98d5fbdeff6102dc765028e241594ee89ff, CI 19o2 seulement ; pas de push. SDK/Gradle/Cargo/ADB non disponibles sur hôte, pas de compilation Android/Rust/Lint du delta ni de recette. Audit performances reste ouvert : mesures physiques, revue des traitements concurrents et audit de sécurité. Publication verrouillée. Patch global suivant différé.
