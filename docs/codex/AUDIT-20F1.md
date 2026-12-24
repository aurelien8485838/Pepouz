# 20f1 — Contre-audit transversal de consolidation

Base 20e2b : trois SHA-256 conformes, 459 fichiers. Distant confirmé 475eb98d5fbdeff6102dc765028e241594ee89ff, arbre 12824b1d3810867afb10f92a4fb0206cb23ec67a ; la copie de replay du dernier patch possède exactement cet arbre. CI 47577283343 concerne 19o2, non le delta actuel. Comparaison des sources Java avec ce replay : 11 fichiers modifiés (218 insertions, 54 suppressions). Aucun écart Rust, manifeste ou workflow dans cette comparaison. Aucun push.

## Contrôles
- app/build.gradle : package fr.pepouz.app, 1.9.6/35, minSdk 26, cible/compilation 35, Java 17, contrôle obligatoire des quatre bibliothèques natives avant build. Manifeste : sept permissions historiques, sauvegarde désactivée, cleartext interdit par politique Android, activité principale exportée, centre de tests non exporté, services VPN/job protégés par permissions système, fournisseur APK non exporté. Ce contrôle ne remplace pas l'inspection du manifeste fusionné.
- Rules : RuleRuntime sans fournisseur ni ancre de confiance réelle. Liste historique AdGuard via HTTPS, distincte du futur flux signé de cyberprotection. Ne pas annoncer le second comme actif ; qualification fournisseur, licences, distribution signée et intégration réelle restent ouvertes. Les tests synthétiques ne démontrent pas le passage TUN.
- Workflow : publication verrouillée ; build/Lint, quatre ABI, contrôle taille <5 Mio, alignement, signature debug et audit Maven prévus. Absence de gradle/verification-metadata.xml confirmée : A-008 demeure ouvert ; ne pas assimiler les audits Maven aux empreintes approuvées. A-014 revue humaine des licences ouverte.
- Régression : suite JVM complète code 0, 257 tests Python dans 14 suites (97 UI, 34 confidentialité). Branding 29 ressources verrouillées, 47 XML et 10 en-têtes PNG contrôlés ; supply-chain source OK (27 références actions, 6 actions épinglées, 44 paquets registre). Aucun changement fonctionnel lors de cette passe documentaire.

## Portes de validation restantes
1. Produire le delta global contre l'arbre distant exact et rejouer sur base propre ; conserver le PDF historique original.
2. Nouvelle CI du delta exact ; inspecter journaux et artefacts, Lint, RustSec, quatre ABI, taille, signature, SHA-256, alignement. CI précédente non substituable.
3. A-008 : provenance indépendante, revue et approbation des empreintes Maven, build strict et test négatif ; A-014 : licences et obligations de distribution. Aucun contournement du verrou release.
4. Recette Android : installation/migration, VPN et DNS v4/v6 UDP/TCP, exceptions, reprise réseau, arrière-plan/rotation/arrêt processus, imports/exports, consentement, confidentialité, UI clair/sombre et TalkBack. Voir docs/VALIDATION-RC.md et docs/TEST-BETA-1.9.0.md.
5. Mesures comparatives : APK <5 Mio, PSS repos <50 Mio, activité <80 Mio, surcoût DNS médian <50 ms, reprise <10 s, écart batterie <2 points/24 h ; critères provisoires, pas de résultat physique nouveau.
6. Décision PO sur périmètre de cyberprotection non active et validation de publication, signature officielle. Les 40 propositions atelier 7 non validées en bloc restent hors engagement.

Limites : revue transversale ciblée, pas audit exhaustif de chaque ligne ni pentest. SDK/Gradle/Cargo/ADB non disponibles localement. Pas de nouvelle compilation, mesure physique ni inspection des artefacts de CI dans cette passe. Version inchangée, pas de permission/dépendance ajoutée. Prochain 20f2 : matrice de recette et preuves documentaires, puis patch global selon décision PO.
