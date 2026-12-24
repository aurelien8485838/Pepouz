# Audit 21f129 — J2 : qualification réseau ciblée et transfert des acquisitions

Base locale 21f128 : archive et patch SHA-256 conformes. Git temporaire reconstruit depuis le ZIP (pas le dépôt distant). Distant vérifié en lecture seule : codex/jalon-1-21f119, SHA 446d920c16ceae4096880e4f516350065fdab3fe, CI 75 success, run 47882169566. Aucun push.

## Correction utile
L'outil unique de validation produisait une archive sans acquisition.json et avec un nom CERT incompatible avec son propre lecteur historique. La nouvelle campagne réseau, compatible avec ce lecteur, crée un manifeste horodaté UTC des téléchargements réussis (taille et SHA-256), conserve les échecs dans report.json, et n'accorde aucune admission. Nom CERT canonique et URL de la page des conditions reconnue. Le mode --network-only exige --network et ne répète pas les suites hôte. Les autres modes restent disponibles. Aucun changement Android, dépendance, permission ou politique de blocage. Tests supplémentaires : absence de consentement, interopérabilité producteur/lecteur avec échec partiel conservé. Le manifeste ne prouve ni fraîcheur des observations ni indépendance ou droits d'une source.

## Exécution réelle
`python3 scripts/validate-j1.py --network --network-only --output /tmp/pepouz129-proofs` : sortie 1 ; archive produite. Quatre téléchargements, curl code 6 (DNS), compilation H4 code 0, 24/24 requêtes de laboratoire échouées avec UnknownHostException. Aucune source nouvelle acquise, aucune conclusion de disponibilité générale. Archive d'essai et logs conservés séparément. Autorisation réseau de laboratoire déjà accordée par PO ; aucune interrogation de domaine malveillant réel.

## Contrôles
`python3 scripts/test-validate-j1.py` 8/8 ; `python3 scripts/test-review-j1-acquisition.py` 10/10 ; `python3 -m unittest discover -s filter-lab/tests` 286/286, chaînes synthétiques RSA passées ; `python3 scripts/test-ci-checks.py` 15/15, `python3 scripts/check-branding.py` conforme, `python3 scripts/test-supply-chain.py` 9/9, `python3 scripts/check-supply-chain.py` conforme. Batterie JVM complète non rejouée (moteur inchangé depuis 21f128). Aucun APK, Windows natif ni corpus indépendant validé.

## Transfert opérateur
Depuis l'archive de sources 21f129 décompressée, PowerShell :

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\scripts\PEPOUZ-VALIDATION-J1.ps1" -Network -NetworkOnly
```

Python 3.11+, Java 17+, curl, accès réseau ; aucune installation automatique. Retourner le ZIP Pepouz-J1-* généré dans Téléchargements même si sortie non nulle. L'outil garde son nom historique ; aucune réouverture de J1. Revue locale via `python3 scripts/review-j1-acquisition.py <archive>` si au moins PSL et acquisitions valides ; une archive sans PSL n'est pas admissible à la revue. Les tests réseau H4 actuels mesurent des profils candidats historiques, pas une preuve d'admission du secours. La qualification des corpus indépendants, des droits, H4/H5, l'industrialisation et l'APK restent à traiter. J2 ouvert. Aucun déploiement, publication, dépense ou signature officielle.
