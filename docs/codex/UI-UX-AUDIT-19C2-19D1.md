# Pépouz’ — lot 19c2 / 19d1 : couleurs sémantiques et logo expressif statique
5 décembre 2026 — candidate 1.9.6 / 35, publication verrouillée.

## Base
- Archive locale `Pepouz-1.9.6-lot19c1-projet.zip` et quatre documents associés : cinq SHA-256 conformes au manifeste de la livraison précédente. ZIP extrait dans un dépôt de travail synthétique propre, HEAD initial `68f228d15f19bb7d052d7b1d8b4d3c536f401e22` (aucune filiation GitHub revendiquée).
- Branche distante `codex/preparation-1.9.6`, HEAD `7422fa9f102dc679fe7c301f8f486ec054b69abd` confirmé de nouveau via GitHub avant modification. CI66 historique 47536745290, huit jobs actifs réussis, deux ignorés ; journaux et artefacts non réinspectés, aucune nouvelle CI. Comparaison exhaustive de l'arbre distant/local ouverte. Les développements 18c–18e sont conservés dans le ZIP de référence.
- AGENTS.md, suivi, contrat UI/UX 19b, registre, audit 19c1, sources MainActivity et HomeUiState, palette et tracés officiels V2 examinés.

## Défaut constaté et correction
Le rendu de l'accueil associait le repli TCP/UDP dégradé et les incidents/pannes DNS à la même ressource `pepouz_error.png`, dont les couleurs sont vertes. Les états de transition utilisaient le même visuel que la pause volontaire. Les libellés faisaient la distinction, mais la présentation n'était pas conforme aux choix du PO.

19c2 : deux fichiers de ressources `pepouz_status_colors.xml` (values et values-night), indépendants de la palette de marque V2. Valeurs proposées par le développeur pour satisfaire la distinction chromatique approuvée et le seuil 4,5:1 ; les codes hex exacts n'avaient pas été imposés par le PO. Réutilisation du rouge `pepouz_error` existant, non duplication. Palette originale, fonds de cartes et boutons inchangés.

| Rôle | Clair : trait / fond | Sombre : trait / fond |
|---|---|---|
| Alerte | #8A4B00 / #FFF0DC | #FFCF78 / #4A3118 |
| Incident | #B3261E / #FCE8E8 | #FFB4AB / #4B2525 |
| Information | #245BA9 / #E6EFFC | #B8D5FF / #223A56 |

12 paires nouvelles contrôlées : chaque trait sur son fond de mascotte et sur la surface d'accueil, dans les deux thèmes. Minimum 5,555:1 (rouge clair sur fond de mascotte). Les 12 paires historiques de branding restent contrôlées séparément. Ces rapports concernent les valeurs de ressources, pas le rendu antialiasé, la perception de tous les utilisateurs ou la conformité globale.

19d1 : trois VectorDrawable 64 dp, viewport 128, déclinés des SVG officiels `mascotte-pause.svg` (alerte et transition), `mascotte-error.svg` (incident), mêmes tracés, épaisseurs, terminaisons et coins ; seules les couleurs sont adaptées. Le sourire et la pause existants restent les PNG d'origine. Le logo d'en-tête, les icônes de lancement, tous les PNG et SVG officiels sont inchangés. Aucun redessin par IA, aucune dépendance. Le gris de pause volontaire demeure proposé et non appliqué : expression neutre d'origine, titre neutre, état explicite.

`HomeUiState.tone()` introduit une classification purement visuelle (cinq familles pour neuf états) sans changer `resolve()`, `full()` ni `warning()`. `MainActivity.render()` choisit une ressource et la couleur du titre en fonction de cette famille ; le switch des titres/détails existants est conservé. ACTIVE = sourire vert ; DEGRADED = neutre orange ; DNS_OUTAGE, DNS_OUTAGE_UDP_ONLY, INCIDENT = sérieux rouge ; STARTING, RECONNECTING, TRANSITION = neutre bleu ; PAUSED = neutre d'origine. La panne DNS avec repli UDP garde les deux informations. Le statut cyber DNS reste distinct et n'est pas activé implicitement. Le bouton, les compteurs, les gardes de cycle de vie, la fréquence d'actualisation et la politique d'accessibilité existantes restent inchangés. Le changement de drawable reste conditionné à l'identifiant, la ressource est libérée dans onStop. Aucun mouvement ajouté ; transition 240 ms et respect des préférences système restent pour le lot animation. Aucun changement de chaînes, moteur, réseau, stockage, permission, dépendance, workflow, version ou publication.

## Validation réellement exécutée
- Suite JVM sur Java 21.0.12.1, cible 17 : première exécution de `scripts/test.sh` interrompue par la limite de 120 s après SecurityFeedRefreshTest. Recompilation avec la commande javac identique du script puis exécution séparée des onze tests restants (SecurityFeedManifestTest à CyberSelfTestTest) : chacun code 0. Les 60 commandes de tests du script ont donc produit leurs résultats attendus en deux passages ; ne pas présenter le script monolithique comme terminé avec exit 0. HomeUiStateTest 202 assertions (+10) couvrant les 64 combinaisons historiques et les neuf états, CyberSelfTestTest 42 assertions.
- Python 3.13.5 : 14 scripts de tests, 207 tests réussis, dont 47 de politique UI (44 historiques + contraste sémantique, fidélité des tracés, raccordement des familles). Les contrôles historiques sont préservés, sauf l'assertion de l'ancienne couleur d'alerte remplacée par la vérification des cinq associations effectives. Branding (30 XML, 15 en-têtes PNG), supply-chain (27 références, 6 actions épinglées, 44 paquets) réussis. Vérification du diff et archive : voir journal externe de livraison.
- Pas de Gradle/SDK/NDK/Cargo/ADB disponibles ; pas de compilation des classes Android, des ressources par AAPT2, de JNI, Lint, nouvelle CI ou test sur téléphone. L'exécution sur hôte ne prouve pas l'absence de régression de rendu, le comportement Android des vecteurs ou les performances. Pas de nouvel APK. Tests à réaliser : thèmes clair/sombre et recréation, passage rapide entre les neuf états, reprise onStop/onStart, changement système, texte agrandi, TalkBack (annonce unique de l'état), maintien des actions et des indications UDP/TCP, absence de scintillement et validation des couleurs sur écran réel.

## Suite
19c2 et 19d1 livrés localement (fondations et logo expressif statique). 19d : recette du rendu et transition animée restent ouvertes ; traiter la transition dans le lot animation pour ne pas modifier la cadence de rafraîchissement. Prochain : 19e, Design System natif (cartes, bordures et boutons), puis 19f navigation. Les 40 décisions d'atelier 7 restent proposées ; les détails des 36 choix approuvés globalement à l'atelier 1 demeurent non récupérés. Patch global différé ; aucune écriture distante ; publication verrouillée.
