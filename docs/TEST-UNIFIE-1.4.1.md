# Recette Pépouz’ unifié 1.4.1 — résultats à relever

## Préparation
1. Vérifier le commit et le workflow unique vert; télécharger `Pepouz-test`, vérifier le SHA-256 de l'APK décompressé et la signature avec apksigner. Vérifier l'identifiant `fr.pepouz.app`, les quatre ABI et la taille. Ne pas diffuser le Debug.
2. Désactiver l'ancien VPN et désinstaller l'ancienne application `.tcp` si présente; ses réglages ne sont pas transférés. La mise à jour du paquet principal nécessite le même certificat; en cas d'incompatibilité, sauvegarder les réglages nécessaires, puis désinstaller le paquet principal et réinstaller (perte des données locales). Ne pas contourner la sécurité Android.
3. Noter modèle, Android, HyperOS, commit, réseau, DNS privé et taille de page (`adb shell getconf PAGE_SIZE`, facultatif). Ne pas activer le blocage hors VPN; savoir déconnecter le VPN dans les paramètres. Utiliser Termux/dig (application distincte non exclue), après avoir mesuré le fonctionnement sans VPN. DNS privé à rétablir après les tests.

## Tests réseau
Après activation, le statut TCP doit passer de STARTING à READY. Un état READY confirme l'initialisation, pas la connectivité effective. Le diagnostic local ne génère pas de requête.

| ID | Action | Critère |
|---|---|---|
| U01 | `dig +notcp +ignore +time=10 +tries=1 @10.231.0.2 example.com A` | NOERROR, compteur UDP IPv4 augmente |
| U02 | Même commande avec `doubleclick.net` | NXDOMAIN et compteur de blocage si pas d'exception |
| U03 | `dig -6 +notcp +ignore +time=10 +tries=1 @fd42:4250::2 example.com AAAA` | NOERROR, compteur UDP IPv6 augmente |
| U04 | Même commande IPv6 avec `doubleclick.net` | NXDOMAIN et blocage IPv6 |
| T01 | `dig +tcp +time=10 +tries=1 @10.231.0.2 example.com A` | NOERROR, compteur TCP IPv4 augmente |
| T02 | Même commande avec `doubleclick.net` | NXDOMAIN et blocage TCP IPv4 |
| T03 | `dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA` | NOERROR, compteur TCP IPv6 augmente |
| T04 | Même commande IPv6 avec `doubleclick.net` | NXDOMAIN et blocage TCP IPv6 |
| T05 | Deux séries de 4 clients TCP simultanés par famille, puis 5 à 10; pendant ce temps U01 | Sessions réutilisées, saturation bornée, UDP continue, aucune confusion des réponses |
| T06 | Client de test envoyant deux requêtes sur le même socket TCP avant lecture | Deux réponses associées dans l'ordre; dig en processus séparés ne prouve pas ce cas |
| F01 | Ajouter/retirer une exception locale `doubleclick.net` puis refaire U02/T02 | La décision locale change, réponse amont indépendante |
| F02 | Actualiser les filtres et contrôler l'heure/statut; domaine autorisé et bloqué | Pas de régression de filtrage; ancienne liste conservée en cas d'échec |
| R01 | Wi-Fi/5G, mode avion, veille, dix activations/arrêts, redémarrage/révocation | État cohérent, Internet rétabli, aucun crash/ANR |
| R02 | DNS privé automatique puis strict, portails captifs | Comportement consigné; possibles contournements/échecs |
| R03 | Exceptions d'applications, applications légitimes | Fonctionnement attendu |

## Repli TCP
Les tests Java injectent une erreur de chargement native et un échec de polling dans un worker simulé. Une véritable injection de défaillance Android doit se faire dans un build de diagnostic interne dédié, non distribué; aucun bouton de panne ni bibliothèque volontairement cassée n'est livré. Vérifier que les deux workers sont arrêtés, que le statut/notification indiquent UDP uniquement, que les paquets vers le DNS TCP virtuel restent dans le tunnel sans envoi direct, et qu'UDP fonctionne. Les clients TCP peuvent expirer; ce n'est pas une conversion automatique des connexions TCP en UDP. Pause puis activation : nouvel état, nouveaux workers, compteurs réinitialisés. Un crash natif fatal nécessite la récupération Android du processus; ne pas assimiler cette situation au repli Java.

## Mesures et sortie
Comparer sans VPN puis Pépouz’ unifié sur le même appareil et conditions (PSS, latence, batterie 24 h puis 7 jours). `adb shell dumpsys meminfo fr.pepouz.app` et `adb shell dumpsys batterystats fr.pepouz.app` sont facultatifs. Mesurer la taille réelle, pas le ZIP. Le blocage DNS ne garantit pas la suppression des publicités intégrées au contenu. Tester un corpus réel et les faux positifs; les 20 000 comparaisons synthétiques ne sont pas un score publicitaire.

En cas de perte durable d'Internet, crash répété ou surchauffe, couper le VPN. Transmettre uniquement compteurs et messages expurgés (pas de domaines privés, clés ou journaux complets). Les résultats de cette recette ne sont pas acquis. Publication verrouillée jusqu'à validation complète.
