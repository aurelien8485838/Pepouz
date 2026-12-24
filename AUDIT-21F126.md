# Audit 21f126 — J2 : normalisation DNS sans chaîne intermédiaire majuscule

Base locale 21f125 : ZIP et patch SHA-256 conformes. Base Git temporaire reconstruite, pas le dépôt distant. Référence historique 446d920c16ceae4096880e4f516350065fdab3fe / CI75 non revérifiée ici.

## Modification
Dns.parseName et aliasName replient A–Z vers a–z pendant le décodage ASCII, au lieu de construire la chaîne originale puis appeler toLowerCase(Locale.ROOT). Tous les autres octets conservent leur traitement et les validations sont inchangées. Évite la chaîne originale supplémentaire pour les noms contenant des majuscules ; aucun gain quantifié de CPU, heap ou batterie. Aucun changement de format réseau, cache exact-wire, règles, permissions, dépendances, UI ou activation officielle.

## Preuves
Compilation de la première liste javac --release 17 de scripts/test.sh réussie. CoreTest 396 assertions (dont les 256 octets possibles en étiquette d’un octet et comparaison de casse) et 100000 entrées aléatoires ; DnsPolicyTest 1432 assertions et 10000 mutations CNAME ; NetworkTest 44 assertions et 100000 réponses mutées ; CacheHitAllocationTest 20003 ; DeepSecurityTest 60016. Quatre commandes Python obligatoires code 0. Pas de suite JVM intégrale, build APK, test physique, corpus indépendant ni qualification réseau dans ce lot. J1 clôturé, J2 ouvert. Aucun push, publication, dépense ou signature officielle.
