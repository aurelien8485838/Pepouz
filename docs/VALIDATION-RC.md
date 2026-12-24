# Pépouz’ — porte de validation avant 2.0.0 RC

État courant : candidate 1.9.6/35 non diffusable ; voir [dossier de validation](VALIDATION-1.9.6.md). Les tableaux datés ci-dessous restent historiques ; les critères de promotion restent applicables.

La candidate de prévalidation 1.9.1 (30) ne constitue ni une RC validée ni une publication officielle. La publication reste désactivée. Ne pas considérer une CI verte, un nombre élevé d'assertions ou un APK debug signé comme une preuve de qualité sur appareil. Les preuves doivent concerner la révision exacte proposée à la promotion.

## État de départ (3 décembre 2026)

| Contrôle | 1.9.0, CI 47108825133 | 1.9.1 |
|---|---|---|
| Java, Python, Rust/JNI, quatre ABI | PASS | Java/Python locaux seulement ; CI attendue |
| RustSec strict | PASS, 45 entrées, 1597 avis chargés, aucun avis affiché | CI attendue |
| Lint | 0 erreur, 4 avertissements historiques par variante | CI attendue, examiner chaque changement |
| APK universel, SHA-256, 16 Kio | PASS, 2447345 octets | À vérifier |
| Signature debug v2 | PASS en CI, non revérifiée localement | À vérifier |
| Graphe Maven runtime | Vide | À vérifier |
| Graphe Maven outillage | Avis connus, audit incomplet | Nouvel audit bloquant, non exécuté en ligne ici |
| Signature officielle et mises à jour signées | NON TESTÉ | NON TESTÉ |
| Recette réelle Android (voir ci-dessous) | NON TESTÉ depuis ces changements | NON TESTÉ |

## 1. CI sur le commit candidat

1. Vérifier branche, commit SHA, workflow et sept jobs ; release ignorée. Consulter tous les logs, pas seulement la couleur du statut. Comparer les tests aux suites historiques. Aucune exemption silencieuse. Examiner RustSec, la version de Gradle, AGP, le rapport JSON Maven, les rapports Lint XML, les erreurs, avertissements et quatre architectures.
2. Le fichier `maven-inventory.json` représente les quatre configurations indiquées dans build.gradle ; `maven-audit.json` doit porter le SHA-256 de ce fichier, le nombre de coordonnées interrogées, les identifiants d'avis et le statut `clear`. Toute anomalie ou indisponibilité est bloquante. Les avis doivent être traités et la CI rejouée. `clear` n'exclut ni les vulnérabilités inconnues, ni les composants hors graphe (SDK, Gradle lui-même, jars imbriqués/shadés, autres configurations/outils), ni un problème d'intégrité des artefacts. Poursuivre la revue de ces éléments ; aucune exemption ajoutée.
3. Télécharger l'artefact de la bonne exécution, vérifier SHA-256 du ZIP et de l'APK, CRC, tailles, identité du package `fr.pepouz.app`, versionName/versionCode, API26/35, quatre ELF, alignements ZIP/ELF 16 Kio et signature réelle. Conserver les preuves ; une signature debug n'est pas la clé officielle.

## 2. Recette sur appareil

Suivre `docs/TEST-BETA-1.9.0.md` intégralement sur le véritable APK candidat. Conserver les données localement ; ne partager que les rapports volontairement expurgés. Couvrir Redmi API36 arm64, un ancien Android API26–28 et un autre appareil récent si disponibles ; noter les appareils réellement testés et les cas non testés. Ne pas désinstaller une application signée différemment sans sauvegarde et consentement.

| Critère | Objectif | Résultat / preuve |
|---|---|---|
| PSS au repos | < 50 Mio | NON TESTÉ |
| PSS en activité | < 80 Mio | NON TESTÉ |
| Surcoût DNS médian comparatif | < 50 ms | NON TESTÉ |
| Reprise réseau | < 10 s | NON TESTÉ |
| Écart batterie sur 24 h | < 2 points en conditions comparables | NON TESTÉ |
| Endurance et récupération | aucun crash ni panne durable observés | NON TESTÉ |
| Filtrage réel | UDP4, UDP6, TCP4, TCP6, blocage et exception | NON TESTÉ |
| Exclusions et révocation VPN | vérifiées | NON TESTÉ |
| UI, texte 200 %, thème sombre, TalkBack | parcours réels validés, captures expurgées | NON TESTÉ |
| Installation et mise à jour signée | signature identique, version croissante, SHA-256, consentement et refus des anomalies | NON TESTÉ |

Les mesures de latence et batterie doivent comporter un témoin et leurs limites ; les mesures PSS concernent le processus entier. Un objectif manqué nécessite une analyse, correction ou décision explicite et documentée avant promotion. L'expérience d'un appareil n'établit pas la compatibilité universelle.

## 3. Décision humaine

Avant la RC : remplir les preuves ci-dessus, traiter les défauts bloquants, auditer le graphe réel et les composants hors graphe, examiner la signature et les mises à jour en environnement de recette sans fausse release officielle. Une RC ne doit pas être publiée comme stable. Avant la 2.0.0 finale : vérifier la révision exacte, les vraies captures, la clé de signature officielle et sa continuité, la provenance et le fichier de checksum, la documentation des limitations, puis obtenir une autorisation explicite. Aucun secret dans les rapports ou fichiers de développement.
