# Pépouz’ 1.3.1 — Audit réseau et décision TCP

## Corrections
- Resolver: après trois échecs de résolution (exceptions ou réponse non valide), suspension des nouvelles tentatives pendant cinq secondes; une seule requête de sondage à la réouverture. Les réponses DNS SERVFAIL/REFUSED valides sont distinctes des erreurs de transport; Net tente le fournisseur de secours puis restitue la réponse d'erreur si disponible. Les changements de réseau réinitialisent la santé du résolveur et le cache. Une réponse d'une ancienne génération ne peut pas repeupler le cache.
- DnsVpn: centralisation de la récupération sur le looper principal; fermeture avant arrêt explicite et en cas d'échec de démarrage; deux tentatives de reconstruction, puis arrêt du service. Le contrôle périodique (5 s, lorsque le looper fonctionne) signale une panne persistante après 30 s depuis le premier échec si au moins trois échecs sont survenus. Le budget de reprise peut être réinitialisé après 60 s de session et un état de résolution sans erreur. Pas de garantie de délai absolu: Android peut suspendre le processus et les délais de socket ne constituent pas une échéance globale. Le mode VPN permanent/lockdown peut modifier l'effet de l'arrêt sur l'accès Internet. La protection peut être interrompue; ne pas confondre arrêt et filtrage actif.
- Cache: vieillissement conservateur par arrondi à la seconde supérieure, rejet des TTL à bit de poids fort et des retours en arrière de l'horloge. Toujours borné à 256 entrées et 512 Kio de budget estimatif. EDNS et réponses négatives non mémorisés. HTTP cache désactivé pour DoH; une réponse avec Age positif est refusée plutôt que de prolonger artificiellement son TTL. Cela reste une politique conservatrice, pas une implémentation complète du cache HTTP RFC 8484.
- Notifications: état réel à vérifier sur appareil. Les changements de capacités réseau non pertinents ne vident plus systématiquement le cache.

## Étude DNS TCP
RFC 7766 et RFC 9210 requièrent UDP et TCP pour un résolveur complet. Le TUN expose des paquets IP et non des sockets TCP déjà établies: une simple connexion Socket ou une conversion DoH ne suffit pas à répondre aux SYN reçus par le TUN. Le filtrage DNS sur TCP reste donc absent.

Options étudiées:
1. Pile TCP Java artisanale: conserve l'APK sans code natif mais complexité élevée (états, retransmissions, fenêtres, segmentation, temporisation). Rejetée pour la version stable.
2. lwIP (C, BSD): pile embarquée à étudier; nécessite intégration TUN, JNI, compilation NDK multi-ABI, audit de mémoire native et licence.
3. smoltcp (Rust, 0BSD): candidat préférentiel à prototyper pour son approche embarquée et sa gestion explicite des ressources; nécessite Rust/NDK, interface JNI, compilation et mesures de taille par ABI. Aucun composant externe n'a été importé ni compilé ici. Ne pas considérer le choix définitif avant les mesures.
4. DNS privé externe Android: solution alternative sans VPN local, mais ne permet pas de conserver toutes les fonctionnalités locales et les exclusions. Non retenue comme remplacement sans accord.

Plan d'intégration: isoler TCP/53 sur les deux IP virtuelles, réutiliser le filtrage et le résolveur Java via interface bornée, gérer le framing DNS sur deux octets, connexions persistantes, requêtes multiples et délais, limiter mémoire/sessions, tester segmentation/retransmission/fermeture et fuzzing, valider sur Android 8+ et ABI ARM/ARM64/x86/x86_64. Comparer poids/RAM/batterie avant adoption. Ne pas router tout le trafic Internet pour ce besoin.

Sources: https://www.rfc-editor.org/rfc/rfc7766.html ; https://www.rfc-editor.org/rfc/rfc9210.html ; https://www.rfc-editor.org/info/rfc8484/ ; https://developer.android.com/reference/android/net/VpnService.Builder ; https://github.com/lwip-tcpip/lwip ; https://github.com/smoltcp-rs/smoltcp

## Limites / risques ouverts
- TCP, fragmentation et extensions IPv6, DNS privé/DoH propre aux apps, portails captifs: non résolus. DNS local dépend de la disponibilité des fournisseurs HTTPS et de leur résolution initiale via le réseau sous-jacent.
- Watchdog: comportement Android non testé; les sessions saines sans trafic peuvent réinitialiser le budget; une panne intermittente ou des réponses DNS valides mais inutilisables peuvent ne pas être détectées. Les requêtes simultanées déjà lancées ne sont pas annulées par le circuit de panne; quatre workers limitent leur nombre par session. Les délais de lecture ne limitent pas la durée totale d'une réponse lente. À vérifier et renforcer après compilation.
- Les règles, réponses DNS complexes et vérification de signature APK nécessitent toujours audit complémentaire. Aucun test de performance physique ni audit indépendant.
- Java autonome: 45 + 32 + 53 assertions réussies; deux campagnes de 100 000 entrées. Voir TESTS.txt. Aucun SDK Android/Gradle local, aucune compilation Android ni Lint effectués. CI et tests sur appareil indispensables.

## Décision de sortie
Version de développement uniquement. Garder BP_RELEASE_APPROVED désactivé. Phase réseau 1.3 non clôturée; TCP et validation Android restent des critères bloquants. Priorité suivante: prototype de pile TCP et première CI Android avant extension fonctionnelle.
