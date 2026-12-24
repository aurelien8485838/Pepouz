# Moteur TCP smoltcp et historique du prototype

L'APK universel embarque la bibliothèque native construite à partir de ce répertoire via la CI. Pour le moteur courant, utiliser le Cargo.lock versionné et les commandes `--locked` du workflow Android, qui fait aussi tourner les tests JNI. La section suivante décrit l'état initial de l'étude. Le prototype JNI mono-connexion doit rester disponible aux tests hôte, mais ne doit plus être compilé dans les bibliothèques Android. Le contrôle des symboles exportés de chaque ABI vérifie cette séparation ; la CI doit encore valider la modification.

## Prototype isolé — historique

Version d'étude épinglée à 0.12.0, pas une recommandation de version de production. Vérifier les avis RustSec et la version maintenue avant adoption. Licence amont 0BSD. Aucun code Rust n'est incorporé à l'APK. Aucun binaire natif n'est livré.

`cargo test --manifest-path experimental/smoltcp/Cargo.toml` (Rust stable compatible avec la dépendance). Deux scénarios de boucle locale IPv4/IPv6 sont écrits, non exécutés ici faute de Cargo/Rust. Le verrou Cargo.lock devra être généré, examiné et commité après résolution réelle. Le job CI expérimental compile et teste sans publier d'APK.

Le prototype utilise des sockets TCP smoltcp sur un périphérique IP Loopback, des buffers fixes de 4 Kio et une boucle bornée. Le serveur renvoie une réponse synthétique; il ne résout pas réellement de DNS. Le cadrage incrémental Java est testé indépendamment; il n'est pas relié à ce prototype.

## Intégration envisagée, non réalisée
- Périphérique IP alimenté exclusivement par le TUN existant; adresser les deux IP virtuelles, filtrer port 53; aucune route par défaut supplémentaire.
- Un seul thread propriétaire de l'interface et des sockets; une file bornée pour réponses/résolution Java. Pas d'appel HTTPS bloquant sur ce thread.
- 8 sessions initiales, RX/TX 4 Kio par session (64 Kio de buffers TCP), délai inactif 10 s; plafonner les messages en attente et les octets cumulés. Cadrage DNS sur 2 octets, messages jusqu'à 65535 octets; ne pas tronquer silencieusement le flux TCP.
- Réutiliser règles, cache et résolveur DoH; tag de génération de tunnel sur toutes les requêtes. Rejeter réponses obsolètes et fermer proprement sur arrêt/reconnexion.
- JNI minimal, copies bornées, aucune référence Java locale conservée entre appels, aucune exception/panique traversant FFI; mesurer les quatre ABI Android et le surcoût APK avant adoption.
- Tester segmentation, retransmissions, FIN/RST, connexions persistantes, requêtes successives, IPv4/IPv6, sessions simultanées, saturation, délais, réponse >512 octets, arrêt pendant résolution et fragmentation.

Références : https://docs.rs/smoltcp/0.12.0/smoltcp/ ; https://www.rfc-editor.org/rfc/rfc7766.html ; https://www.rfc-editor.org/rfc/rfc9210.html .

## 1.3.3 — bridge JNI expérimental
Le code `src/bridge.rs` expose un socket TCP de test sur une famille IP à la fois via des files bornées. `java/.../NativeTcp.java` définit le contrat; `NativeSmoke` vérifie le chargement natif, les boucles locales et les limites. Aucun composant de ce répertoire n'est empaqueté dans l'APK. Ne pas utiliser le prototype sur le trafic réel. Un seul thread doit posséder une instance et appeler stop; ne pas relancer sur un autre thread sans nettoyage. `poll` reçoit le temps monotone relatif au démarrage (ms). `offer` retourne 1 si accepté, 0 si saturé, -1 si invalide; `write` retourne le nombre d'octets acceptés, ou -1. `take` et `read` retournent un tableau vide en l'absence de données, null en cas d'erreur. L'assemblage DNS et la résolution sont encore séparés; il manque le cycle de vie des sockets et la liaison au VPN.

Sur Linux avec JDK 17 et Rust 1.85.1 :
```
cargo +1.85.1 generate-lockfile
cargo +1.85.1 test --locked
cargo +1.85.1 build --locked
mkdir -p classes
javac --release 17 -d classes java/fr/pepouz/experimental/*.java
java -Xcheck:jni -Djava.library.path=target/debug -cp classes fr.pepouz.experimental.NativeSmoke
```
CI prévoit également 4 compilations NDK. Ces commandes n'ont pas été exécutées ici (sauf javac). Le Cargo.lock n'est pas encore disponible.

## 1.3.4
`NativeTransport` relie expérimentalement le pont JNI au contrat Java `TcpTransportAdapter`. Compilation Java uniquement; aucun test natif exécuté. Le socket n'est pas recyclé, le FIN provoque un arrêt conservateur et les callbacks doivent être isolés par instance. Pour compiler le smoke test, ajouter les quatre classes communes Dns, TcpDnsFraming, TcpSessions et TcpTransportAdapter au javac (voir workflow). Les connexions natives simultanées restent à implémenter.
