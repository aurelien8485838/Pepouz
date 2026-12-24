# Audit 1.9.5/34 — Continuité DNS en cas d'incident amont

## Base et périmètre

ZIP local 1.9.4 (SHA-256 `ac70d5d68ebd6b3f4b7b4c4a301fa3fead8ffa41277e49203584dfe59f1cae64`). La branche 1.9.4 n'a pas été trouvée sur le dépôt distant lors de cette intervention ; la dernière base distante connue validée est 1.9.3 `b6d30b27096c4a400d09ae6c649f524da0187a89`, CI 47198320019. Le patch est incrémental sur 1.9.4. Ne pas l'appliquer directement à 1.9.3. Le chantier Maven reste séparé.

## Correction

Le watchdog détectait une panne DNS amont prolongée (au moins trois échecs et 30 secondes) et appelait `tunnelFailed`, fermant le TUN même lorsqu'il restait fonctionnel. Désormais il publie un état DNS perturbé sans fermeture du TUN. Le circuit existant de `Resolver` reste inchangé : cache borné, délai de cinq secondes après l'ouverture du circuit, une seule sonde à la fois sur les nouvelles requêtes autorisées, pas de requête de surveillance supplémentaire, pas de repli DNS non filtré. `DnsPolicy` continue de traiter localement les domaines refusés ; les chemins UDP/TCP existants renvoient SERVFAIL en cas d'échec de résolution. Une interruption effective du TUN conserve la récupération bornée 1.9.4.

L'accueil et la notification emploient la même politique de présentation et signalent également un incident TCP simultané (UDP seul). L'état perturbé est rafraîchi par le watchdog existant toutes les cinq secondes ; un changement de réseau réinitialise l'état du résolveur, ce qui ne prouve pas une connexion opérationnelle. La notification dépend des réglages Android. Le drapeau d'incident est effacé à la fermeture du tunnel. Pas de nouvelle permission, dépendance, tâche périodique ni sonde active. Pause manuelle toujours accessible.

## Vérification

`bash scripts/test.sh` réussi (dont 328 assertions de reprise et 192 assertions UI sur 64 combinaisons). 12 nouvelles assertions dans RecoveryTest vérifient le refus local sur les quatre canaux logiques pendant la panne, sans appel amont ; 96 assertions supplémentaires dans HomeUiStateTest. Les huit suites Python réussissent (135 tests), dont un nouveau contrôle statique de la séparation panne DNS / rupture TUN. Contrôles branding et chaîne de compilation réussis ; `git diff --check` réussi. Journaux livrés séparément. Tests JVM et contrôles statiques, pas de compilation Android/Rust ni d'essai physique dans cet environnement.

## Recette physique avant promotion

1. Sur un réseau de test, activer le VPN et vérifier un nom autorisé et un nom volontairement bloqué sur UDP/TCP IPv4/IPv6 ; relever les compteurs sans journaliser les domaines utilisateurs.
2. Rendre indisponibles les résolveurs amont sur ce réseau (sans bloquer le trafic local de test). Répéter des requêtes autorisées, vérifier l'incident après le seuil de 30 secondes et le rafraîchissement du watchdog ; vérifier que le TUN reste actif et que les refus locaux fonctionnent sur les canaux disponibles. Les réponses autorisées non cachées peuvent échouer. Ne pas assimiler cet essai à une garantie contre les DNS propres aux apps.
3. Restaurer les résolveurs et réessayer une requête autorisée non cachée ; vérifier reprise et retour d'état, sans reconstruction du TUN. Mesurer le délai réel, sans supposer un maximum garanti.
4. Tester transitions Wi-Fi/mobile, portail captif, pause volontaire, révocation VPN et interruption TUN. Vérifier la notification et le repli TCP visible. Si la navigation est impossible, la pause volontaire reste disponible ; selon Android et sa configuration, elle peut rendre la navigation non filtrée.
5. Recette mémoire/CPU/autonomie et endurance comparative, puis audit CI exact (APK, signature, Lint, quatre ABI, Maven, RustSec, licences).

Limites : politique volontairement conservatrice pendant l'incident DNS ; une indisponibilité durable peut gêner la navigation et la reprise dépend de nouvelles demandes autorisées. Le test ne prouve pas la continuité réelle de toutes les routes Android ni l'absence de fuite en cas de panne TUN. Pas de modification du moteur natif. Examen juridique, intégrité cryptographique Maven, contre-audit et recette physique ouverts. Publication verrouillée. Aucun push.
