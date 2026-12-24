# Recette filtrage Pépouz’ 1.4.0

Statut : protocole prévu, aucun résultat appareil prérempli.

## Préconditions
- Les deux workflows verts pour le même commit 1.4.0; rapport Lint, signature v2, alignement ELF/ZIP, taille de chaque APK.
- Utiliser un Redmi volontaire; un seul VPN actif à la fois, aucun blocage hors VPN. Installer les variantes uniquement depuis les artefacts vérifiés. Si signature debug incompatible, sauvegarder les réglages nécessaires puis désinstaller l'ancienne variante avant installation (réglages perdus). Conserver la possibilité de couper le VPN.
- Noter Android/HyperOS, commit, version, réseau, DNS privé, statut des filtres. Déconnecter les autres VPN. Ne modifier le DNS privé que pour le test et rétablir son réglage initial ensuite.

## Tests contrôlés (Termux non exclu du VPN)
| ID | Action | Critère |
|---|---|---|
| F01 | VPN normal, `dig +notcp +ignore +time=10 +tries=1 @10.231.0.2 example.com A` | NOERROR, réponse valide |
| F02 | Même commande pour doubleclick.net | NXDOMAIN et compteur UDP IPv4 augmente |
| F03 | `dig -6 +notcp +ignore +time=10 +tries=1 @fd42:4250::2 doubleclick.net AAAA` | NXDOMAIN et compteur UDP IPv6 augmente |
| F04 | Activer TCP expérimental et refaire F01-F03 | Pas de régression UDP |
| F05 | `dig +tcp +time=10 +tries=1 @10.231.0.2 doubleclick.net A` | NXDOMAIN et compteur TCP IPv4 augmente |
| F06 | `dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA` | NOERROR et compteur TCP IPv6 augmente |
| F07 | Ajouter exception doubleclick.net puis refaire F02/F05, retirer ensuite | Blocage local n'augmente plus; réponse amont non garantie |
| F08 | Actualiser les filtres sur réseau disponible | Statut actualisé; noter réussite ou échec, vérifier navigation |
| F09 | Interrompre le réseau pendant actualisation | Pas de remplacement par une liste partielle; règles locales ou dernière liste valide fonctionnelles |
| F10 | Comparer un corpus de domaines publics légitimes et publicitaires, même réseau, 1.3.6 puis 1.4.0 | Comparer réponses, compteur, latence; documenter faux positifs |
| F11 | Ouvrir navigateur, cartes, messagerie et applications légitimes | Pas de perte de service attribuable au filtre; noter exceptions nécessaires |
| F12 | Comparer site de test public, même navigateur et réglages avec/sans VPN | Score indicatif uniquement, ne pas confondre avec couverture globale |

## Mesure et sortie
Répéter UDP/TCP, Wi-Fi/données, veille et changement réseau selon TEST-TCP-ANDROID.md. Mesurer PSS, latence et taille de liste réellement téléchargée sur même appareil; ne pas comparer des périodes d'usage différentes. Aucune collecte de domaines utilisateurs; transmettre seulement les résultats de tests publics, compteurs et messages expurgés. Échec bloquant : perte durable de connexion, crash, blocage erroné de domaines autorisés, rejet incorrect d'une liste valide. En cas d'incident couper le VPN. Aucun passage stable avant correction des anomalies élevées et tests d'endurance.
