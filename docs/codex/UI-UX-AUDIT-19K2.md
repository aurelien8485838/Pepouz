# Pépouz’ — 19k2 / 8k2 : interfaces secondaires

Base 19k1 vérifiée SHA-256 `397446b0526c26491c9a08e5a30d4f1c513be12b286c1fbc5bbed446f7e5705d` ; les trois empreintes du manifeste correspondent. Git local synthétique c697605de445f3383413d552f9e20a0f681329e3, distant non revérifié, aucun push. Version 1.9.6/35.

## Corrections
- SecurityDiagnosticActivity : distinction liste vide, résultat partiel et absence de résultat exploitable ; pluriel Android ; erreurs d'export courtes avec action possible et avertissement de fichier incomplet maintenu. Périmètre des applications visibles, consentement, données agrégées, URI et formats historiques inchangés.
- CyberSelfTest : exception RuntimeException traitée sans résultat fictif ; libération du verrou avant remise du résultat au thread UI, garde de cycle de vie et d'opération concurrente conservée. Pas de modification du moteur ni du test lui-même.
- Notifications : extension native BigText du message de mise à jour, sans modification de canal, ID, action, permission ou état VPN.
- 15 chaînes et un pluriel ajoutés ; deux tests statiques supplémentaires, assertion de confidentialité adaptée au nom de variable de remise sans changer le contrat d'export.

## Validation
14 suites Python, 242 tests dont 82 UI et 34 confidentialité, code 0 ; contrôle branding 29 ressources verrouillées et 47 XML, supply-chain, suite JVM complète code 0. Le JVM ne compile pas les activités Android ; les modifications UI sont contrôlées statiquement. Aucun SDK/Gradle/ADB/Cargo trouvé ; compilation Android/Rust/Lint et recette physique non exécutées. Distant non revérifié. Contrôler notifications développées sur appareil, zéro/partiel, exception du worker et annonces TalkBack, rotation et export annulé. Les autres écrans secondaires et la rédaction exhaustive restent ouverts. Les 40 choix de l'atelier 7 ne sont pas explicitement confirmés. Aucun changement de permission, dépendance, moteur, ressources officielles ou version. Publication verrouillée. Prochain : 8l, finition rédactionnelle transversale, puis 8m. Patch global différé.
