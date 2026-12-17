# Pépouz’ — Lot consolidé d'optimisation avant J4

Date : 17 décembre 2026. Base distante e6c5c060fe070869abf1f71173a40a1195110667 ; arbre Git 0f195f5cbf14256dbc74270e94e39e6cdff8c154. Aucun changement de version, package, autorisation, source de confiance, fournisseur, plafond ni verdict de qualification.

## Modifications
- DNS UDP : la question intégralement validée par le lecteur TUN est réutilisée pour la politique locale, uniquement pour le même tableau possédé par le paquet. Les autres entrées (TCP et chemins ordinaires) conservent leur parsing ; une preuve d'un autre tableau ne peut éviter le parsing. Contrôles de génération, profil, alias et réponse intacts.
- Résolveur : réutilise la question validée et la validation complète de la réponse immédiatement après l'échange pour l'insertion interne du cache. L'API publique DnsCache.put valide toujours les données. Toutes les contraintes cache IN/EDNS/TTL/enveloppe, mutation ID, remplacement NXDOMAIN, copie défensive, budget et éviction sont conservées.
- Nettoyage TTL : le watchdog déjà existant demande au résolveur de pruner uniquement les entrées expirées au plus une fois par minute ; aucun nouveau timer ni I/O, aucune éviction anticipée d'entrée valide. La métrique ABSENT peut remplacer EXPIRED pour une recherche après purge ; aucun faux hit/miss compté pendant la purge elle-même.
- Watchdog : une seule actualisation notification par cycle (y compris changement d'état DNS), une lecture de santé et horloge pour la logique de récupération, cadence 5 s conservée. Pas de changement de délai de protection ou de basculement.
- DoH : contrôles Age et MIME sans regex/tableau/substring, même sémantique stricte. Longueur connue : lecture bornée par tranche de 8 Kio, EOF et contrôles d'annulation conservés.
- Filtres signés : le manifeste authentifié fournit la longueur exacte y compris HTTP chunked ; lecture directe dans tableau final (pas de ByteArrayOutputStream + copie finale). Digest, signature, longueur et deadline inchangés. Les frontières nécessitant des copies défensives restent intactes.
- Parseur Ads scoped : traitement par blocs bornés 8 Kio, rejet de flux non progressant, annulation avant/après lecture, limite exacte et EOF stricts, header comparé octet par octet ; chaque règle n'alloue plus une chaîne intermédiaire préfixée. Sémantique d'exactitude/suffixe, rejet doublons, limites et immutabilité conservés.
- UI : coalescence des nettoyages APK simultanés (un seul thread en attente/exécution), nouvelle tentative possible au prochain démarrage Activity, aucune mise en cache de verdict de signature et aucune modification du contrôle d'installation.

## Mesure de l'optimisation du parseur (hôte)
Reproduction : scripts/benchmark-scoped-feed.sh CHECKOUT_BASE. Corpus synthétiques canoniques exacts, 15 parseings de chauffe, 21 mesures par processus, ordre old/new/new/old, heap 128–256 Mio, ThreadMXBean allocations du thread mesuré. Aucun corpus utilisateur. JVM 21, niveau de source/cible Java 17 local (ct.sym absent). Deux exécutions séparées confirment les allocations, latence hôte variable.

| Taille | Ancien octets alloués | Nouveau octets alloués | Réduction |
|---:|---:|---:|---:|
| 6538 | 1186176 | 767528 | 35,3 % |
| 100000 | 18106240 | 11706024 | 35,3 % |

Dernière exécution, médianes de chaque JVM, ms : 6538 ancien 2,129/2,302 ; nouveau 1,930/1,932. 100000 ancien 56,819/50,249 ; nouveau 30,541/24,854. Premier essai : 6538 ancien 2,406/2,465 et nouveau 1,989/2,184 ; 100000 ancien 64,974/53,552 et nouveau 28,480/26,647. Allocation totale temporaire pendant parsing, pas heap retenu ni PSS Android. Les tailles ne constituent pas une autorisation d'élargir un corpus réel.

## Tests
- Suite scripts/test.sh entièrement réussie via module jdk.compiler du runtime 21 avec -source 17 -target 17 (shim local uniquement, absence de ct.sym donc pas de --release 17 strict ; CI JDK réel requis). Tests DNS réseau/mutations, cache 10031 assertions, policy 1447, HTTP 107, signature TLS locale 105, store 100, etc. Tests ajoutés : preuves question incorrectes, purge TTL/diagnostics, parité MIME/Age, tranches lecture bornée, parseur fractionné/progrès invalide/annulation.
- test-experimental-privacy.py (57 tests), test-ci-checks.py, test-supply-chain.py, check-supply-chain.py, check-branding.py réussis. L'ancien script test-android-privacy.py, non sélectionné par CI expérimentale, a 3 échecs et 2 erreurs identiques sur arbre de départ et candidat (manifeste/test center/release historique). Aucun assouplissement de ces contrôles.
- CI652 base intégralement verte (jobs obligatoires). CI du nouveau commit requise pour javac --release 17, Android, Rust, JNI, Lint, APK 4 ABI et recette.
- Aucun APK nouveau ni gain de PSS/CPU/batterie physique revendiqué ; le benchmark n'est pas une preuve d'autonomie.

## Arbitrages
- Les réductions de threads TCP, slots, TTL, cache vivant, délais, changement de préférence de secours DNS, suppression de validations ou de réauthentification lors d'une reconstruction VPN, migration de processus ou nouvelle bibliothèque HTTP sont écartées dans ce lot faute de preuve de bénéfice et de parité opérationnelle. Surveiller la répartition PSS, notamment UI/ART/native/TLS, sur une version privée proche release avant de choisir une intervention ciblée.
- Préserver objectif premier : version finale. G3 qualification indépendante, clés privées locales et consentement opérateur ; aucun verrou de publication, H4 ou SignedFeedBootstrap levé. J3/J4 restent ouverts.
