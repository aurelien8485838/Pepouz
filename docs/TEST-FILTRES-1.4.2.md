# Recette Pépouz’ unifié 1.4.2

Préconditions : workflow unique vert, signature et SHA-256 vérifiés; installer le seul APK de test, désactiver les anciens VPN, conserver la possibilité de couper Pépouz’. Ne pas activer le blocage hors VPN. Noter version Android, HyperOS, réseau et DNS privé; rétablir les réglages initiaux après test. Termux doit être non exclu du VPN.

| Cas | Commande (Termux avec dnsutils) | Attendu |
|---|---|---|
| U4 | `dig +notcp +ignore +time=10 +tries=1 @10.231.0.2 doubleclick.net A` | NXDOMAIN et compteur UDP IPv4 |
| U6 | `dig -6 +notcp +ignore +time=10 +tries=1 @fd42:4250::2 doubleclick.net AAAA` | NXDOMAIN et compteur UDP IPv6 |
| T4 | `dig +tcp +time=10 +tries=1 @10.231.0.2 doubleclick.net A` | NXDOMAIN et compteur TCP IPv4 |
| T6 | `dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 doubleclick.net AAAA` | NXDOMAIN et compteur TCP IPv6 |

Refaire les quatre commandes avec example.com : réponse valide selon réseau, compteur de traitements augmente, compteur de blocage local inchangé. Ajouter une exception doubleclick.net, refaire les quatre cas, vérifier que les blocages locaux n’augmentent plus (réponse amont non garantie), retirer l’exception. Répéter avant/après actualisation des filtres. Voir TEST-UNIFIE-1.4.1.md pour mobilité, veille, démarrage/arrêt, endurance et repli. Aucun test physique n’est prérempli.

Pour évaluer les publicités visibles, comparer les mêmes sites et applications, avec/sans VPN, même réseau et navigateur, sans autre bloqueur; noter les erreurs et faux positifs, pas les domaines personnels. Un score de test public ne mesure pas toutes les publicités; les annonces servies par le même domaine que le contenu peuvent rester visibles. Mesurer PSS et latence via diagnostic local. Ne pas publier avant recette et audit final.
