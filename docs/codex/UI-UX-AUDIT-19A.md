# Pépouz’ — lot 19a / atelier 8a : audit préalable UI/UX
Date : 5 décembre 2026. Version 1.9.6 / 35, inchangée.

## Référence et intégrité
- Dépôt aurelien8485838/Pepouz, branche codex/preparation-1.9.6, HEAD distant 7422fa9f102dc679fe7c301f8f486ec054b69abd (lot 18b).
- CI66 https://github.com/aurelien8485838/Pepouz/actions/runs/47536745290 : métadonnées vérifiées, 8 jobs réussis, 2 ignorés (maven-checksum-candidate, release). Journaux détaillés et artefacts non inspectés ; cette CI ne valide pas 18c–18e.
- Base locale restaurée depuis Pepouz-1.9.6-bloc3-18e-projet.zip ; SHA-256 6278e00ea627cc74a060d8606e7684e2db1ec8c6424e5dc9f776cf1eb803325f ; journal 18e ddc17e09de486981ab4ca51a492ee38f575ec5a92ca2d5ce3dc87c400d97dfc6. Deux empreintes conformes au manifeste, ZIP intact. Dépôt de travail temporaire propre, commit de référence synthétique b103d08b7ec7dae02953be99d6ba963c84bbef8f (sans lien de parenté revendiqué avec GitHub).
- Arbre distant non tronqué, 419 entrées. Comparaison ciblée de 13 blobs locaux/distant : 11 identiques, dont MainActivity, BrandUi, HomeUiState, TestCenterActivity, Notifications, SecurityFeedStore et 5 PNG ; 2 divergences, CyberSelfTest et SecurityDiagnosticActivity. Conservation de la base locale 18e impérative ; pas de remplacement par le distant, comparaison exhaustive restant à faire.

## Décisions et identité
Ateliers 1–6 : 296 décisions explicitement approuvées, dont logo expressif prioritaire. Le dernier QCM de 40 choix d'accessibilité (atelier 7) n'a pas reçu de validation explicite ; poursuite de l'audit sans assimiler « Continue » à l'approbation de toutes les réponses. Les exigences minimales d'accessibilité déjà approuvées restent applicables. Le détail original des 36 réponses de l'atelier 1 n'a pas été retrouvé : aucune reconstitution fictive.

Référence graphique vérifiée : docs/branding/05-design-system/tokens.json, INTEGRATION.md et LISEZ-MOI.md, ressources Android originales. Vert forêt #174D37, menthe #D6F5C4, crème #F7F9F2, accent #79B65B ; thème sombre fond #101C15, surface #19291F, primaire #D6F5C4. Police système Android sans-serif (Roboto). Les anciens aperçus turquoise et la mascotte générique ne sont pas la charte officielle. Les ressources vectorielles mascotte-happy.svg, mascotte-pause.svg, mascotte-error.svg existent dans le kit 06-illustrations ; les PNG officiels existants montrent les trois expressions sur fond menthe. Logo de lancement et logo de marque préservés.

## Écarts entre code réel et cible
| Périmètre | Existant contrôlé | Travail restant |
|---|---|---|
| Design system | BrandUi natif ; boutons 48 dp minimum, rayon principal 24 dp, secondaire 16 dp ; carte principale 24 dp | Harmoniser dimensions approuvées, ressources, bordures et contrastes ; conserver composants Android natifs et compatibilité API 26 |
| Navigation | Accueil MainActivity défilant, réglages repliés, activités SecurityDiagnosticActivity et TestCenterActivity | 4 espaces validés, parcours de retour, focus et restauration ; conserver actions, disponibilité des mises à jour et gardes existantes |
| Accueil | ImageView mascotte 64 dp, état et région d'annonce textuels ; compteur réel de session | Logo expressif officiel, distinctions couleur et état, raccourcis réels ; aucun compteur fictif |
| Protection | 9 états HomeUiState, activation et arrêt du VPN existants | Adaptation visuelle sans changement du moteur, explications de permission et confirmation adaptée avant arrêt |
| Activité | Compteur de blocages, centre de tests et rapports ; absence de journal de navigation persistant | Présenter les données réellement disponibles, pas de création implicite d'un historique de domaines |
| Diagnostic | Tests, progression, export, consentement réseau, gardes de concurrence et confidentialité | Représentation harmonisée, préservation des formats et gardes, textes localisés |
| Réglages | Sections repliées et actions existantes | Regroupement, distinction des commandes sensibles, pas de préférences fictives |
| Accessibilité | Contrastes statiques, cibles 48 dp, états textuels, focus et protections testés statiquement | Contrôle sur appareil, TalkBack, police 200 %, petits écrans, paysage, animations réduites ; atelier 7 à confirmer |

## Correspondance visuelle proposée (pas encore implémentée)
| État moteur | Expression / couleur | Information |
|---|---|---|
| ACTIVE | Souriante, verte | Filtrage actif selon le périmètre réellement vérifié |
| DEGRADED | Neutre, orange | Fonctionnement dégradé (repli UDP) |
| DNS_OUTAGE, DNS_OUTAGE_UDP_ONLY, INCIDENT | Sérieuse, rouge | Problème de fonctionnement explicite selon l'état |
| PAUSED | Neutre, grise | Désactivation volontaire |
| STARTING, RECONNECTING, TRANSITION | Neutre, bleue | État transitoire, jamais une garantie de protection |

Les deux variantes gris/bleu restent des recommandations de traitement distinctes, pas de nouveaux états métier. Le choix orange/rouge ci-dessus est une proposition de classement des états existants à contrôler au lot de raccordement ; pas de score global ni indication de sécurité totale. Cyberprotection DNS non activée. Ne modifier ni HomeUiState.resolve ni logique de décision du moteur pour un objectif esthétique. Aucune animation permanente.

## Vérifications réalisées dans cette passe
- Java 21, compilation JVM ciblée --release 17 ; Python 3.13.5.
- HomeUiStateTest : 192 assertions / 64 combinaisons, succès.
- Python : test-ci-checks 14, test-supply-chain 9, test-ui-policy 42, test-android-privacy 34 ; 99 tests au total, succès.
- check-branding : 25 XML, 15 en-têtes PNG et contrastes, succès (contraste minimum des paires mesurées 6,68:1).
- check-supply-chain : 27 références d'actions, 6 actions épinglées, 44 paquets registre, succès.
- Les 42 assertions CyberSelfTest, 202 tests Python et suite JVM complète mentionnés au lot 18e relèvent du journal antérieur vérifié, pas d'une réexécution de cette passe.
- Gradle, Cargo et ADB indisponibles : aucune compilation Android/Rust, Lint, nouvelle CI ou recette sur appareil. Aucun changement de code d'exécution, permission, dépendance, moteur, ressources ou version. Publication verrouillée. Pas de push, fusion ou tag. Patch global différé.

## Suite ordonnée
8b / lot 19 : consolider la spécification versionnée, distinguer les 296 choix approuvés des 40 proposés et des éléments originaux non retrouvés ; établir la correspondance des fonctions réelles et critères de recette. Ensuite fondations (8c), logo officiel (8d), composants (8e), navigation (8f), écrans (8g–8k), textes, animations et accessibilité (8l–8n), intégration et tests (8o). Respecter AGENTS.md et les lots non publiés 18c–18e ; traiter les écarts et conserver toutes les gardes avant changement structurel. Le lot 19a clôt la passe d'inventaire ciblée, pas l'audit complet ni l'implémentation.
