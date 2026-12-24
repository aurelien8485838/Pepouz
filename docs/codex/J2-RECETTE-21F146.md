# J2 — campagne hôte consolidée 21f146

Le nom de l'entrée historique `validate-j1.py` est conservé pour compatibilité. Elle ne ferme aucun jalon. L'exécution sans argument réseau ne contacte pas les sources publiques (les tests TLS privés utilisent la boucle locale). Python 3.11+, Java 17+, Bash/Git Bash et OpenSSL sont requis ; pas d'installation automatique.

## Windows (PowerShell, depuis le ZIP extrait)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\PEPOUZ-VALIDATION-J1.ps1"
```

Conserver l'archive de résultats et le code retour. L'ancien contrôle direct `test-android-privacy.py` conserve le contrat historique non-boot et n'est pas applicable en tant que suite indépendante à cette candidate. La suite actuelle `test-experimental-privacy.py` hérite de ses contrôles et redéfinit les invariants remplacés par l'architecture approuvée ; elle est obligatoire. Le rapport mentionne explicitement la non-applicabilité de la suite historique.

Pour les acquisitions et le probe H4 public uniquement, avec consentement explicite et sans modification du DNS système :

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\PEPOUZ-VALIDATION-J1.ps1" -Network -NetworkOnly
```

Transmettre les archives même en cas d'échec. Ne pas modifier le candidat ou le script pendant une campagne. Les empreintes des journaux attestent leur cohérence, non leur authenticité indépendante. L'identité du validateur est contrôlée au début et à la fin ; ce n'est pas une attestation cryptographique de tout l'arbre de sources.

## Preuves encore indispensables pour J2

- Qualification des droits, attribution, indépendance et fraîcheur des sources ; corpus Ads et Security indépendants, seuils et bornes contractuels. Aucune admission C3 sur les seules acquisitions techniques.
- H4 : couple principal/secours réellement qualifié (les seules requêtes de démonstration sont insuffisantes) ; H5 : corpus indépendant, budget et apport mesuré. Aucune activation automatique.
- Qualification opérationnelle des cycles ; validation Windows/Linux et CI du SHA exact, Java/Rust/JNI, RustSec, Lint, quatre ABI, APK universel signé de recette, alignement, empreinte et taille. Le test de capacité Linux `test-large-signed-feed.py` reste une recette séparée (GNU time), pas une étape portable implicite. Aucune signature officielle.
- Contre-audit des exigences J2 et décision de passage, après preuve des critères ; mesures physiques définitives au J3.

Le patch cumulatif part de l'arbre Git reconstitué depuis le ZIP 21f119 vérifié, le correctif CI74 et quatre fichiers ajustés aux blobs distants. L'empreinte complète de l'arbre correspond exactement à celle du commit GitHub `446d920c16ceae4096880e4f516350065fdab3fe` : `2014a1337c617f8ea2f00cc0478b44808f8c675b`. La branche distante a été revérifiée en lecture seule et la CI 75 historique est confirmée réussie. Ne pas appliquer sans contrôle du SHA de départ, d'un arbre propre et `git apply --check` sur la branche de recette. Ne pas utiliser les patches intermédiaires en plus du cumulatif. Aucun push ni publication automatique.

## Relecture hors ligne (ajout 21f147)

Pour une archive hôte sans réseau : `python3 scripts/review-host-campaign.py archive.zip --candidate 21f146` (adapter l'identifiant ; par défaut le candidat local). Le validateur local doit être identique à celui qui a produit le rapport. Code 0 : cohérence et réussite déclarée ; code 1 : échec hôte cohérent ; code 2 : archive refusée. Ce lecteur indépendant du producteur n'atteste ni l'authenticité ni la qualification des protections, et ne ferme pas J2. Les preuves réseau sont traitées séparément.
