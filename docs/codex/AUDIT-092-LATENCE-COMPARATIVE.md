# Pépouz’ 0.9.2 — campagne de latence comparative

CI729 (50649160105, 34ee300ef3cc8cd9de4d2faf5028f671efa20794) : 9 jobs obligatoires réussis, deux ignorés. Le binaire officiel 0.9.2/code 39 reste inchangé. La sonde nouvelle est exclusivement dans androidTest, dans le paquet expérimental de test déjà construit par CI, pas dans la production ni dans l'ancien probe privé fr.pepouz.recette.

## Protocole reproductible

Pour chaque réseau déclaré (Wi-Fi, mobile), sur un téléphone de test autorisé avec Pépouz’ 0.9.2 exact et les deux protections actives :
- 4 cas d'échauffement par les deux chemins ; puis deux répétitions de 16 cas (2 domaines bénins example.com/example.net, A/AAAA, IPv4/IPv6 virtuels, UDP/TCP).
- 32 paires, 16 référence d'abord et 16 tunnel d'abord. La référence est une requête DNS binaire POST à l'URL HTTPS Cloudflare Security déjà approuvée, sans redirection, sans désactivation de TLS, sans DNS clair direct. Le chemin tunnel utilise les deux adresses DNS virtuelles. Chaque chemin doit renvoyer une réponse positive cohérente au message DNS attendu. Aucun domaine personnel.
- La mesure est prise dans le processus Android, non sur la durée ADB. Les deux chemins sont mesurés avec le VPN actif. 36 requêtes par chemin (72 au total, hors résolution éventuelle du nom du serveur HTTPS et trafic système). Le collecteur vérifie le paquet signé de production et le hash du probe avant/après, propriétaire VPN et uptime ; boot comparé si observable. Il ne modifie ni VPN ni réglages, et ne lance que la sonde de test après consentement.

Rapport local : latences individuelles, médianes, p95 nearest-rank, min/max, différence appariée (tunnel moins référence), globalement et par transport/famille IP virtuelle. Échec, doublon, ligne manquante, durée aberrante ou nonce incorrect refusés. Aucun identifiant appareil brut ou boot ID conservé. Pas de transmission.

## Utilisation après CI réussie

Récupérer uniquement l'APK **app-debug-androidTest.apk** de l'artefact expérimental du commit exact ; le hash doit correspondre au fichier Pepouze-probe.apk.sha256 de cette CI, à vérifier indépendamment. Ne pas installer le candidat expérimental principal ni remplacer l'APK officiel. Sur appareil de recette dédié, installation manuelle du probe test uniquement (adb install -t, après contrôle d'empreinte ; si conflit de signature, arrêter et ne désinstaller aucune application). La possibilité d'installer/lancer le probe seul sur l'appareil physique n'est pas encore confirmée. Ne pas réutiliser le pin du probe privé antérieur.

    py -3 scripts/qualify-private-092-latency.py --probe-sha256 EMPREINTE_CI_EXACTE --network Wi-Fi --output RAPPORT-WIFI.json
    py -3 scripts/qualify-private-092-latency.py --probe-sha256 EMPREINTE_CI_EXACTE --network mobile --output RAPPORT-MOBILE.json

Exécuter séparément après sélection manuelle du réseau et consentement. Les rapports doivent être en dehors du dépôt/kit. Regrouper avec revue de campagne via --latency RAPPORT-WIFI.json --latency RAPPORT-MOBILE.json --latency-probe-sha256 EMPREINTE_CI_EXACTE, en plus des rapports habituels. Le reviewer recalcule les statistiques et refuse les nonces/networks dupliqués.

## Limites d'interprétation : ne pas fermer le critère du surcoût intrinsèque

Le chemin direct est une référence chiffrée fixe vers le fournisseur principal, mais on ignore le fournisseur effectivement utilisé par le VPN, les hits de cache, l'état des connexions TLS et la résolution du nom HTTPS. Le cache local peut accélérer une mesure tunnel par rapport à une requête directe. Une différence négative ne démontre pas un gain net ; une différence positive n'est pas un surcoût intrinsèque. Les paires et l'ordre équilibré réduisent certains biais, sans garantir l'appariement des états. Le critère historique <50 ms n'est donc pas évalué automatiquement par cette sonde. En cas d'écart notable, instrumentation indépendante plus fine à envisager, sans toucher à la production si possible. La recette physique, l'endurance reportée, le renouvellement des filtres en fenêtre autorisée et l'admission finale restent nécessaires.

7 groupes nouveaux Python, 10 groupes de revue de campagne réexécutés localement. Pas de javac/SDK local ; compilation Android du probe en CI à constater. Aucune mesure physique ni publication effectuée.
