# Audit ciblé 1.9.4 — récupération VPN

Base : b6d30b27096c4a400d09ae6c649f524da0187a89 (CI 47198320019, 8 jobs actifs réussis, release ignorée).

## Correction
- `DnsVpn.startTunnel` distinguait mal démarrage initial et reconstruction : toute exception de reconstruction arrêtait le service, même si une seconde tentative était prévue. La reconstruction utilise désormais le même budget que la perte du tunnel. Temporisations de 1 et 2 secondes, au maximum deux tentatives, sans réinitialisation lors d’un démarrage dupliqué. Le démarrage initial conserve l’arrêt sur erreur.
- Les transitions restent sérialisées sur le looper principal ; les notifications de reconnexion sont conservées et les callbacks supprimés à l’arrêt. La révocation interdit la récupération et annule les tentatives. Une requête de démarrage reçue pendant l’arrêt est ignorée ; la réactivation après destruction est à tester.
- Aucun changement des DNS, permissions, dépendances, JNI, filtrage ou branding. Version 1.9.4/33. Publication interdite.

## Limites
Le budget ne constitue pas un délai maximal garanti de reprise. Le test JVM vérifie le budget, pas les callbacks Android ni `Builder.establish()`. Une panne DNS prolongée continue à fermer le tunnel ; une connexion non filtrée est alors possible suivant les réglages Android. Ce comportement et l’indication UI de disponibilité DNS nécessitent un chantier distinct. Aucun changement de politique fail-open/fail-closed sans recette. Pas de nouveau test physique ni de compilation Android/Rust locale.

## Recette à exécuter
Sur appareil de test : provoquer une perte de tunnel et un premier échec de reconstruction, vérifier deux tentatives au plus, puis une interruption explicite sans reprise spontanée ; tester révocation pendant temporisation, démarrages répétés, changement Wi-Fi/mobile, mode avion, DNS indisponible, reprise après 60 s de stabilité, état UI/notification et DNS UDP/TCP v4/v6. Vérifier également arrêt/réactivation rapide et rechargement des exclusions. Ne pas désactiver les protections système pour le test hors environnement contrôlé. Mesurer le temps réel de reprise, sans assimiler les délais programmés aux mesures.
