# Pépouz’

Pépouz’ est une application Android gratuite. Elle réduit les publicités et les traqueurs, et aide à éviter les sites dangereux, dans les applications comme dans le navigateur.

**État : développement et essais privés. Aucune version publique n’est encore proposée.** Les fichiers produits par les tâches automatiques de ce dépôt servent aux essais. Ne les installez pas.

## Comment ça marche

- Pépouz’ utilise le VPN d’Android pour filtrer sur le téléphone. Aucun trafic ne passe par un serveur de Pépouz’.
- Les noms publicitaires sont bloqués par une liste signée, mise à jour automatiquement.
- Les autres noms sont demandés, chiffrés, à un service DNS qui refuse les menaces connues : Cloudflare, ou CleanBrowsing s’il ne répond pas. Quand cette protection est coupée, c’est Cloudflare ou Google.
- Les appareils du réseau local, comme une box ou une imprimante, sont cherchés sur place.

Sans compte, sans publicité, sans abonnement et sans root. Android 8 ou plus récent.

Pépouz’ ne bloque pas toutes les publicités et ne rend pas anonyme.

## Pépouz’ Filter Lab

Pépouz’ Filter Lab prépare, vérifie, signe et met en ligne la liste publicitaire. Le dossier [`filter-lab`](filter-lab) contient ses outils. La clé principale reste hors ligne, chez le propriétaire. Une clé limitée renouvelle la liste automatiquement.

La liste vient d’[AdAway](https://github.com/AdAway/adaway.github.io) (CC BY 3.0), complétée par des [règles écrites pour Pépouz’](filter-lab/supplement/pepouz.txt).

## Se repérer

| Dossier | Contenu |
|---|---|
| `app` | Application Android |
| `experimental/smoltcp` | Moteur réseau natif |
| `filter-lab` | Pépouz’ Filter Lab |
| `scripts`, `tests` | Vérifications |
| `docs/codex/ETAT.md` | État du projet et preuves |

## Contact et droits

Un problème ou une question : pepouz.app@gmail.com

© 2026 Le Dépanneur Numérique. Tous droits réservés. Utilisation commerciale interdite. Les composants et listes de tiers gardent leurs propres licences.
