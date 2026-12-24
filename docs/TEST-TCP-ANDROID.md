# Plan de validation TCP Android — 1.3.6

Aucun test ci-dessous n'a encore été exécuté sur appareil. Les APK Debug ne doivent pas être distribués comme version stable.

## Préconditions
- Les workflows Android CI et TCP experimental doivent être verts pour le même commit. Le workflow TCP doit exécuter les tests Rust, NativeSmoke, NativeMultiSmoke (16 échanges simples et 32 échanges pipelinés attendus), compiler les 4 ABI et produire Pepouz-TCP-test. Vérifier les rapports Lint et le contrôle ELF/ZIP.
- Installer l'APK normal (`Pepouz-test`) et l'APK expérimental (`Pepouz-TCP-test`) uniquement sur un appareil volontaire. Le second porte l'identifiant `fr.pepouz.app.tcp` et le libellé Pépouz’ TCP (test), sans auto-mise à jour APK. Ils peuvent cohabiter, mais Android n'autorise qu'un VPN actif à la fois. Désinstaller les anciens APK debug en cas de signature différente (perte des réglages).
- Ne pas activer le blocage des connexions hors VPN. Savoir désactiver immédiatement Pépouz’ dans les paramètres Android.
- Pour les essais directs, utiliser une application de diagnostic distincte (par exemple Termux et son paquet `dnsutils`, selon disponibilité) non exclue du VPN. Les requêtes générées par Pépouz’ lui-même sont exclues par conception. Ne pas utiliser les seules requêtes d'un shell ADB pour conclure à l'interception des applications.

## Scénarios de bout en bout
Après activation du VPN expérimental et acceptation du consentement Android :

| ID | Action | Critère attendu |
|---|---|---|
| TCP-01 | `dig +tcp +time=10 +tries=1 @10.231.0.2 example.com A` | Réponse valide NOERROR, adresse éventuelle selon DNS |
| TCP-02 | `dig +tcp +time=10 +tries=1 @10.231.0.2 doubleclick.net A` | NXDOMAIN si domaine bloqué dans les filtres locaux, compteur augmente |
| TCP-03 | `dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA` | Réponse DNS IPv6 valide, pas de fuite vers un autre résolveur |
| TCP-04 | Même test IPv6 avec `doubleclick.net` | NXDOMAIN selon filtres locaux |
| TCP-05 | 4 `dig +tcp` simultanés par famille, puis deux séries successives | Réponses associées aux bonnes requêtes, slots libérés |
| TCP-06 | 5 à 10 connexions par famille | Saturation bornée, pas de crash; rétablissement après libération des slots |
| TCP-07 | `dig` sans `+tcp` sur les mêmes adresses | Pas de régression UDP |
| TCP-08 | Interroger un domaine avec réponse volumineuse et TTL réel | Réponse complète sur TCP, limites de mémoire tenues |
| TCP-09 | Ajouter une exception `doubleclick.net`, recommencer | Règle locale n'empêche plus la résolution; réponse amont dépend du fournisseur |
| TCP-10 | Basculer Wi-Fi/données mobiles en cours de résolution | Reprise ou arrêt explicite; jamais de perte durable d'Internet |
| TCP-11 | Mode avion, retour réseau, veille, redémarrage, révocation VPN | Aucune session obsolète, notifications et statut cohérents |
| TCP-12 | Réseau captif, DNS privé automatique puis strict | Documenter le comportement; échec ou contournement possible; aucune promesse de couverture totale |
| TCP-13 | Appareils 4 Kio et 16 Kio | Installation, chargement JNI et échanges réussis; `adb shell getconf PAGE_SIZE` pour identifier la taille |
| TCP-14 | 24 h puis 7 jours d'endurance, plusieurs centaines de cycles | Mesurer PSS, batterie, latence, plantages, éventuels resets |
| TCP-15 | Navigateur, messagerie, applications bancaires, navigation, jeux | Pas de régression de services légitimes; exceptions documentées |

Exemple de charge simultanée (dans l'application de diagnostic) :
```
for i in 1 2 3 4; do dig +tcp +time=10 +tries=1 @10.231.0.2 example.com A > "tcp-$i.txt" & done
wait
```
Les temporisations de 10 s du client sont des paramètres d'essai, pas une garantie. Les limites actuelles sont 4 sessions par famille et une requête DNS en traitement par session. La 1.3.6 traite les requêtes pipelinées en série avec une lecture en attente bornée à 4096 octets; les rafales, les délais et la saturation doivent encore être validés sur Android. Voir docs/DIAGNOSTICS-1.3.6.md.

## Mesures et traçabilité
Consigner le commit, la version Android, le modèle, la taille de page, le réseau, le DNS privé, les résultats des commandes, le temps de réponse et toute anomalie. Ne pas transmettre de domaines privés, clés, adresses personnelles, ou journaux complets contenant des données sensibles. `adb shell dumpsys meminfo fr.pepouz.app.tcp` mesure la mémoire, `adb shell dumpsys batterystats fr.pepouz.app.tcp` aide au diagnostic d'autonomie. Comparer à l'APK normal sur le même appareil et les mêmes conditions.
