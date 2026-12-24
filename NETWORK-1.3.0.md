# Pépouz’ 1.3.0 — moteur réseau, incrément de développement

## Modifications
- Cache positif DNS de 256 entrées et budget estimé de 512 Kio pour les entrées (hors surcoût JVM). TTL minimum de tous les enregistrements, durée maximale 300 secondes, horloge monotone, réduction des TTL au retour, ID de transaction remplacé. Requêtes EDNS, réponses négatives/tronquées, TSIG et SIG exclues du cache. Les règles sont évaluées avant chaque accès au cache.
- Cache invalidé lors des callbacks du réseau par défaut; une réponse d'une ancienne époque réseau ne peut pas repeupler le cache. Les capacités réseau peuvent déclencher une invalidation conservatrice.
- Limite de réponse UDP de 512 octets par défaut ou taille annoncée par OPT, bornée par MTU; TC si dépassement. Aucun moteur TCP ajouté.
- Deux tentatives de réouverture TUN après une erreur de lecture ou écriture (1 puis 2 secondes), annulées à l'arrêt; affichage de reconnexion. Si les tentatives sont épuisées, arrêt du service. L'établissement initial en échec arrête également le service. Android always-on peut relancer indépendamment.
- Requêtes en file depuis plus de 2 secondes rejetées avec SERVFAIL au moment du traitement. DoH: connect timeout 3 s, read timeout 4 s par fournisseur, second fournisseur même si l'ouverture du premier échoue. Ces limites ne constituent pas une échéance globale stricte (résolution de l'hôte, écriture et lectures successives peuvent prendre plus longtemps).

## Validation effectuée
Voir TESTS.txt: tests JVM autonomes, horloge simulée, éviction LRU, vieillissement, absence de mise en cache des réponses non admissibles, invalidation et course réseau, taille UDP et données malformées. Aucun accès Internet ni DNS réel requis par ces tests. Aucun résultat de performance réelle revendiqué.

## Blocages et décisions
- TCP DNS non pris en charge. Un moteur TCP ad hoc, non éprouvé, risquerait de compromettre le réseau. Sélectionner une pile TCP éprouvée et compatible en licence/ABI ou revoir l'architecture; tester handshakes, retransmissions, segmentation, plusieurs messages, fermeture et saturation. La troncature UDP peut donc entraîner un échec de résolution. Ne pas publier en stable.
- Les requêtes EDNS (fréquentes sur Android) ne sont pas cachées; pas de cache négatif. Validation DNS structurelle du cache limitée aux enveloppes et noms propriétaires; RDATA opaque. Ne prétend pas effectuer de validation DNSSEC.
- Le callback et la reprise Android sont implémentés mais non compilés ni testés sur Android. DNS privé, portail captif, HyperOS, bascule réseau, interruption réelle, VPN permanent et comportement sans réseau restent à valider. Pas de détection de panne prolongée des deux upstreams; SERVFAIL et arrêt manuel restent disponibles.
- Aucun SDK Android/Gradle dans l'environnement de test. La CI existante doit être exécutée avant toute validation de cette phase. Verrou BP_RELEASE_APPROVED maintenu; ne pas activer.
