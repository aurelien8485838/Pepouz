# Pépouz’ 1.5.2 — Pic mémoire du chargement

Base : commit GitHub `f55ce3e6ff01e132afbe1faa0db1f9313fba466e` (1.5.1), workflow 46998236567 réussi. Rapports Lint Debug et Release : 0 erreur, 4 avertissements historiques d'icônes chacun; avertissement Node.js 20 de la CI encore présent. APK de test 1.5.1 : 2 514 257 octets, SHA-256 `dbeb3d3bcc0d4ea4c4c636a250a716821915273dfacc4556a47d52ef8bf6e149`; intégrité et empreintes concordantes, signature v2 et alignement validés par CI.

## Modifications
- Construction de Packed : tableau de références rempli directement avec les règles non redondantes, sans nouvelle table de hachage; même ordre et mêmes octets finaux.
- Fusion des règles embarquées et exceptions utilisateur dans l'accumulateur de parsing exclusivement détenu par la construction; aucun ensemble de la snapshot publiée n'est modifié.
- Téléchargement dans le cache privé via tampon de 8192 octets, limite de 16 Mio, validation grammaticale et seuil minimal inchangés. Publication via AtomicFile après construction réussie; aucune requête HTTPS sous verrou Rules. Les analyses de refresh/load sont sérialisées. Une interruption avant commit conserve la snapshot précédente. Le fichier temporaire est supprimé à la fermeture normale, au mieux; un arrêt brutal ou un échec de suppression peut laisser un fichier dans le cache.
- L'index final, les décisions de filtrage, le rapport v2, les quatre ABI et l'identité graphique restent inchangés. Les ensembles de parsing et le tableau de tri restent des allocations temporaires; le disque doit pouvoir accueillir le fichier temporaire et la copie atomique. Pas de nouvelle dépendance.

## Résultats locaux
134 984 assertions Java (132 155 + 2 829), 8 tests Python, contrôle branding. La nouvelle suite couvre la validation avant publication, le téléchargement interrompu ou trop volumineux, les listes courtes, les copies octet pour octet, les exceptions et le compactage. Le remplacement AtomicFile Android n'a pas été exécuté sur appareil.

## Benchmark reproductible
`bash scripts/benchmark-loading.sh /chemin/vers/sources-1.5.1` sous Linux avec JDK 17 et GNU time. Corpus artificiel 198 577 domaines et 11 exceptions, 5 647 965 octets, même index final (5 647 951 octets de payload). JVM distinctes, -Xms16m -Xmx128m, SerialGC, trois essais alternés. Le benchmark simule le téléchargement à partir d'un fichier et l'écriture finale, sans HTTPS ni AtomicFile Android; l'ancienne snapshot retenue est volontairement petite. Pas de mesure de PSS Android, ni preuve de gain énergétique.

| Essai | RSS max ancien (Kio) | RSS max nouveau (Kio) | Construction ancienne (ms) | Construction nouvelle (ms) |
|---|---:|---:|---:|---:|
| 1 | 120308 | 83612 | 836.26 | 696.52 |
| 2 | 116036 | 86200 | 744.07 | 642.82 |
| 3 | 115880 | 86744 | 790.86 | 706.93 |
| Médiane | 116036 | 86200 | 790.86 | 696.52 |

Réduction RSS médiane ~25,7 %, soit ~29,14 Mio; durée médiane ~11,9 % plus courte dans ce scénario. RSS inclut la JVM, pas uniquement les allocations de règles. Mesures indicatives, dépendantes de la GC et du système. La taille retenue du nouvel index ne change pas.

## À valider
Compilation Android et tests JNI en CI, actualisation des filtres avec panne et interruption, PSS avant/après actualisation et au repos avec le rapport v2 sur Redmi, comportement sous faible espace disque, trafic VPN réel IPv6/TCP, endurance. Ne pas publier officiellement.
