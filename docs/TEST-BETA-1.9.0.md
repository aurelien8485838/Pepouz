# Recette bêta 1.9.0 — mesures physiques, pas une certification

## Conditions et traçabilité

Tester le véritable APK issu du commit de recette, vérifier SHA-256 et signature, noter version/code, modèle, API, ABI, version OS, type de réseau, état DNS privé, mode économie, heure, niveau batterie, luminosité et conditions de charge. Ne pas effacer l'application installée pour contourner une incompatibilité de signature sans avoir sauvegardé les rapports et pris une décision explicite. Ne jamais transmettre de domaines personnels, IP, clés ou identifiants. Aucun test réseau sans accord. Les rapports restent locaux jusqu'à export volontaire.

Première cible : Redmi Note 14 Pro 5G, API36, arm64-v8a. Cibles complémentaires à obtenir : API26–28 (ancien appareil), API33–35 (autre constructeur), API36 (autre appareil si disponible). Vérifier les quatre ABI à la CI ; ne pas assimiler cross-compilation à essai matériel. Noter la couverture réellement obtenue et laisser les autres cas NON TESTÉS. APK universel unique.

## Fonctionnement et interface

1. Installer un APK de test compatible, vérifier démarrage et arrêt volontaire du VPN, révocation, autorisation refusée, reprise et indicateur d'état. Le statut vert signifie tunnel prêt, pas protection absolue. Vérifier retour depuis Accueil, rotation, thème clair/sombre, police normale puis 130% et 200% selon options appareil, TalkBack, boutons et champs, navigation clavier. Capturer de véritables écrans sans données personnelles ; ne pas publier les anciennes maquettes comme captures.
2. Dans Termux non exclu du VPN, installer dnsutils si nécessaire (`pkg install dnsutils`). VPN actif, pas d'autre VPN ; désactiver temporairement le DNS privé seulement si nécessaire et le restaurer à la fin. Exécuter les quatre canaux vers les adresses DNS virtuelles :

```
dig +notcp +time=10 +tries=1 @10.231.0.2 example.com A
dig +tcp +time=10 +tries=1 @10.231.0.2 example.com A
dig -6 +notcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA
dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA
```

Répéter avec doubleclick.net (NXDOMAIN si bloqué par les listes), puis exception volontaire temporaire et retrait. Vérifier les deltas des compteurs correspondants ; un résultat synthétique JNI ne suffit pas. Tester exclusions, quatre sessions concurrentes puis saturation et reprise, sans générer de trafic excessif. Faire les tests sur Wi-Fi puis mobile avec couverture correcte. Tester mode avion, sortie de veille, redémarrage, DNS privé strict, portail captif et retrait de l'autorisation VPN. Noter les échecs et le délai jusqu'à la première résolution réussie ; aucune prétention de bloquer tous les mécanismes DNS chiffrés des autres applications. Restaurer les réglages.
3. Vérifier le mécanisme de mise à jour signé sur un environnement de recette contrôlé : APK compatible, empreinte incorrecte, version rétrograde, interruption, reçu manquant, signature différente et annulation de l'installation. Aucun test en publiant une fausse release officielle. Release GitHub verrouillée.

## Mémoire, latence, autonomie

Comparer 1.8.0 auditée et 1.9.0 sur le même appareil et les mêmes listes, conditions réseau et réglages. Trois essais minimum par situation. Attendre la stabilisation après lancement ; utiliser la mesure comparative volontaire (premier plan, Accueil 20 s écran éveillé, revenir, exporter). Le rapport indique la PSS processus, pas la seule mémoire du moteur. Ne pas forcer de GC ni vider les caches entre mesures, sauf protocole séparé explicite. Si ADB autorisé, relever aussi `adb shell dumpsys meminfo fr.pepouz.app` ; shell ADB seul ne prouve pas le passage TUN. Noter la taille d'index, les caches et PSS Java/natif/graphique/système.

Campagnes locales : 30 min puis 2 h puis 24 h. Comparaison VPN ON/OFF dans des conditions sûres et aussi semblables que possible, en inversant l'ordre lors d'une seconde paire. Pas de recharge pendant l'essai, usages et temps écran comparables, même état réseau. Pour OFF, éviter l'usage de sites nécessitant le filtrage ou des données sensibles. Distinguer repos (écran éteint/veille) et activité (charge connue). Les échantillons sont ponctuels, P50/P95 de PSS non pondérés, pas un maximum continu. Les trous de prélèvement, charge branchée, erreurs et changement de tunnel doivent être signalés ; un rapport incomplet n'est pas un succès 24 h. Aucun réveil forcé, aucun test réseau automatique supplémentaire.

Latence : comparer les résolutions de mêmes noms autorisés, même résolveur si possible et même réseau, séries de requêtes identiques, distinguer cache chaud et cache froid, noter méthode et limites. Les histogrammes internes donnent des bornes supérieures de latence, pas un surcoût mesuré par rapport à un témoin. Une comparaison DNS privé/DoH différent est confondue par le résolveur. Mesurer la reprise après une transition réseau par le premier succès DNS ; noter les erreurs et le temps, pas uniquement l'icône.

## Critères provisoires avant RC (à mesurer)

| Critère | Objectif | Résultat actuel |
|---|---|---|
| APK universel signé de recette | < 5 Mio | À relever pour 1.9.0 |
| PSS au repos | < 50 Mio | NON TESTÉ |
| PSS en activité | < 80 Mio | NON TESTÉ |
| Surcoût DNS médian comparatif | < 50 ms | NON TESTÉ |
| Reprise réseau | < 10 s | NON TESTÉ |
| Écart batterie téléphone 24 h | < 2 points en conditions comparables | NON TESTÉ |
| UDP/TCP v4/v6, blocage et exception réels | 4 canaux prouvés | NON TESTÉ |
| Stabilité | aucun crash ni panne durable observés | NON TESTÉ |
| UI et accessibilité | parcours et captures réels validés | NON TESTÉ |
| Mise à jour signée | succès et échecs vérifiés physiquement | NON TESTÉ |
| Audit transitif outillage Gradle | risques résiduels traités | OUVERT |

Ces objectifs ne sont pas des garanties. La batterie est une mesure du téléphone entier, pas une attribution énergétique au seul VPN. Si un objectif manque, analyser les résultats et convenir d'une correction ou d'une limite documentée avant toute décision RC. Publication officielle toujours verrouillée.

## Fiche à remplir par appareil et campagne

- Version/commit/SHA256, modèle/API/ABI, réseau, DNS privé, mode économie, heure et conditions :
- Test UI/TalkBack/rotation/texte/clairsombre : PASS / FAIL / NON TESTÉ, détails :
- UDP4 / UDP6 / TCP4 / TCP6, blocage et exception : PASS / FAIL / NON TESTÉ, compteurs avant/après :
- Transition Wi-Fi/mobile, mode avion, révocation, reboot : résultats et délais :
- PSS début/fin/P50/P95/max, échantillons valides, gaps, CPU, delta batterie, charge :
- Comparaison témoin et limites :
- Crash/panne/impact observable et reproductibilité :
- Rapport TXT et captures expurgées joints volontairement :
