# Complément 1.5.0

Pour la candidate courante 1.9.6/35, utiliser [le dossier de validation courant](docs/VALIDATION-1.9.6.md). Les résultats ci-dessous sont historiques.
Cache : 263 nouvelles assertions locales, suite historique et contrôle branding réussis. CI Android, mesures physiques et publication restent des jalons distincts.

# Critères de validation — Pépouz’ 1.4.3 (non diffusable)

| Contrôle | État |
|---|---|
| Base 1.4.1 | Workflow 46992526260 réussi; release ignorée |
| Java 1.4.2 | 21 869 assertions locales réussies |
| Python | 8 tests locaux réussis |
| Branding | 24 XML, 15 PNG, contrastes : contrôle statique réussi |
| Rust/JNI, 4 ABI, Lint Debug/Release, APK universel | CI 1.4.3 à exécuter |
| Repli UDP | Simulations historiques réussies; Android à tester |
| Filtrage | Corpus embarqué et témoins hors ligne réussis; liste distante et efficacité réelle à mesurer |
| Appareils | Android 8+, Redmi, UDP/TCP, IPv4/IPv6, 16 Kio, migration à tester |
| Ressources | PSS, batterie, latence, endurance à mesurer |
| Sécurité | Audit et traitement des risques à poursuivre |
| Publication | INTERDITE |
| Base 1.4.2 | Workflow 46994276492 réussi |
| Centre de tests | Tests Java du moteur de rapport réussis; interface et JNI sur appareil à vérifier |

Voir docs/TEST-CENTER-1.4.3.md, AUDIT-1.4.2.md et docs/TEST-FILTRES-1.4.2.md.

## 1.5.1
Index compact : comparaisons différentielles et benchmark JVM réussis; PSS réel et CI Android à confirmer. Rapport v2 à valider sur appareil. Publication verrouillée.

## 1.5.2
Base 1.5.1 : workflow 46998236567 réussi, 132 155 assertions Java, 8 tests Python, 7 tests Rust, 48 échanges JNI, quatre ABI, APK de 2 514 257 octets, Lint Debug/Release : 0 erreur et 4 avertissements historiques chacun.
Nouvelle version : 134 984 assertions Java et 8 tests Python locaux réussis; benchmark de chargement sur JVM (RSS médian 116 036 contre 86 200 Kio). Compilation Android, Lint, JNI, actualisation réelle et mesures PSS sur appareil à confirmer. Publication toujours interdite.

## 1.5.3
Base 1.5.2 : workflow 46999941632 entièrement réussi (release ignorée). Nouvelle version : 135 327 assertions Java et 8 tests Python locaux réussis; benchmark JVM de workers simulés, 24 contre 6 cycles cumulés sur 3,2 s. Les callbacks Android, le prélèvement mémoire masqué, Lint, JNI, le véritable tunnel TCP et les performances Android restent à valider. Publication interdite.

### 1.5.4 — Mesures cache et résolution distante
Après validation CI, exporter un rapport V2 après navigation réelle (même tunnel), noter l'occupation estimée, les quatre catégories de consultation, le nombre d'appels distants, leur latence P50/P95/P99 et les erreurs par canal. Comparer plusieurs sessions reproductibles, sans déduire une amélioration réseau d'un test synthétique. Le changement de réseau vide le cache; les compteurs restent cumulés dans le même tunnel. Maintenir les limites et la publication verrouillée. Comparer la mémoire au premier plan / écrans masqués avec la mesure volontaire de la 1.5.3.

## 1.5.6 — Endurance
CI 1.5.5 entièrement réussie (47004071138), publication verrouillée. Avant publication, valider la compilation 1.5.6, les tests de l'adaptateur sur Android, la récupération d'un rapport après interruption, les trois durées et l'arrêt manuel. Effectuer une campagne de 30 min, puis deux campagnes comparables de 24 h (avec et sans VPN), dans des conditions documentées et hors charge. Les intervalles sans échantillons doivent être signalés. Aucun score de stabilité continue ne peut être déduit d'un échantillonnage passif. Voir `docs/TEST-ENDURANCE-1.5.6.md`. Conserver les essais réels DNS UDP/TCP IPv4/IPv6, les transitions réseau et les tests antipublicité séparés. Publication officielle toujours verrouillée.

1.6.0 : tests JVM/Python/branding réussis ; compilation Android, audit RustSec complet et tests physiques à réaliser. Voir AUDIT-1.6.0.md.
