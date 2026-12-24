# Pépouz’ — lot 19g / atelier 8g : refonte de l'accueil

Candidate 1.9.6/35, package fr.pepouz.app. Base BR4 (429 fichiers) : SHA-256 f1d387c2833ebb3d30495031c61e85d11ffc7b3388d9f5ed731f03efc06122d1, trois empreintes du manifeste et CRC vérifiés. Dépôt local synthétique propre e422055b3bd739612f18704ae6f0ffc0c1d9b506, sans filiation GitHub. Branche distante codex/preparation-1.9.6 revérifiée au SHA 7422fa9f102dc679fe7c301f8f486ec054b69abd ; les preuves CI historiques BR4 concernent 18b, aucune nouvelle CI, aucun push. Pas de réinspection des logs/artefacts CI. AGENTS.md, référentiel V2.8, spécification et sections de reprise consultés.

## Constats et corrections
- Accueil BR4 : carte de protection et deux synthèses existantes mais aucun accès rapide ; avertissement d’exceptions et mise à jour en bas. Le compteur ne conserve pas d’historique. Pas d’architecture ou de fonctions à réinventer.
- MainActivity : conservation du logo, des deux cartes synchronisées, du resolver HomeUiState, de tous les titres/détails, du bouton de contrôle VPN et des quatre onglets. Avertissement réel d’exceptions déplacé au-dessus des raccourcis et commande conditionnelle de mise à jour également remontée. Ajout de quatre raccourcis : bilan de sécurité Android et exceptions (Protection), diagnostic réseau et centre de tests (Activité). Le handler exige activité reprise, écran Accueil et Activity valide ; sélectionne l’onglet cible avant d’appeler le handler historique. Le lancement du centre est partagé avec son bouton d’origine et garde l’onglet Activité. Le diagnostic préserve sa garde et son compteur de génération ; si une opération antérieure bloque le diagnostic, le raccourci conduit à Activité sans créer de seconde opération. Le retour depuis les dialogues/centre se fait vers la destination sélectionnée, non directement vers Accueil. Aucun lancement automatique de tests.
- BrandUi : quatre boutons natifs réutilisant le style secondaire et ses retours visuels/focus ; 2 colonnes si largeur de configuration >=360 dp et fontScale <1,3, sinon 1. Espacement 8 dp, minimum 80 dp, hauteur wrap_content, texte non plafonné ; disposition et valeurs adaptatives choisies par le développeur et à valider physiquement. La hauteur des éléments peut varier avec le texte ; l’harmonisation visuelle des rangées est à vérifier en recette. Glyphe de liste de tests 24 dp, trait arrondi 1,8 dp, couleur de thème : création fonctionnelle distincte des emblèmes de marque, utilisée dans Accueil et Activité. Aucun redessin des pictogrammes expressifs ni modification de palette.
- Strings : trois nouvelles chaînes centralisées, aucun changement de clé ou format existant. « Aucun historique conservé. Le compteur peut être remis à zéro. » sous la portée de session réelle. Le compteur initial reste celui du processus, y compris zéro avant première session ; l’absence de session ne peut pas être déduite d’un zéro. L’amélioration de ce distinguo est reportée en 8i plutôt que d’altérer le moteur dans ce lot. Pas de série quotidienne ni de journal de navigation. Limites DNS, statut de la liste de sécurité et mise à jour authentifiée conservés.

## Inventaire de l’accessibilité fonctionnelle
| Action | Avant | Après |
|---|---|---|
| Activer/arrêter VPN | Accueil + Protection | Inchangé |
| Installer mise à jour | Accueil bas + Réglages | Accueil haut + Réglages |
| Bilan sécurité Android | Protection | Accueil direct + Protection |
| Exceptions de domaines | Protection | Accueil direct + Protection |
| Exclusions applications | Protection | Inchangé |
| Diagnostic réseau | Activité | Accueil direct + Activité |
| Tests et audits | Activité | Accueil direct + Activité |
| Actualiser règles, notifications, détails | Réglages | Inchangé |

## Validation sur hôte
- JVM complète `bash scripts/test.sh` code 0 ; HomeUiState 202 assertions, MainTab 19, RuleRuntime 80, CyberSelfTest 42, autres suites dans le journal. Ce sont des tests du socle hôte, pas des tests Android des nouveaux boutons.
- 231 tests Python en 14 suites (71 UI statiques, 34 confidentialité). Ajout de trois contrôles ciblés : ordre/raccordement des raccourcis et gardes, grille native adaptative, texte de non-conservation. Assertion historique d’accès au centre adaptée au handler partagé ; le lancement réel est contrôlé séparément. Test des glyphes étendu à Tests, aucun ancien contrôle retiré. Contrôle de branding et supply-chain réussi. Les 29 fichiers verrouillés ont été comparés directement aux octets du pack V2.8 original : tous identiques. 47 XML Android analysés, références contrôlées par check-branding.py.
- Seules les classes Java MainActivity et BrandUi changent. Moteur VPN/DNS, HomeUiState, MainTab, diagnostics, règles, rapports, stockage, manifeste, workflow et Gradle inchangés. Aucun nouveau polling, permission, dépendance, stockage ou réseau.
- Diff vérifié, delta réappliqué sur une extraction BR4 propre, comparaison octet pour octet et CRC de l’archive produite, SHA-256 publiés dans manifeste séparé. Voir journal.

## Limites / recette à réaliser
SDK/NDK, Gradle, Cargo, ADB et AAPT2 non disponibles. Pas de compilation Android/Rust/JNI, Lint, nouvel APK, mesure physique ni CI du delta. Tester affichage 320/360/411 dp, paysage, grande police et TalkBack ; vérifier focus et ordre de lecture, quatre raccourcis et retour, actions rapides et opération réseau en cours, maintien des onglets et du défilement après rotation, mise à jour disponible, état d’exception, états VPN normal/inactif/transitoire/dégradé. Vérifier la priorité de l’information sur petits écrans et compréhension en 5 s ; objectif non mesuré. Les contrastes des emblèmes restent à arbitrer par le PO si nécessaire, sans retouche implicite. Les 40 choix de l’atelier 7 restent à confirmer et le détail des 36 choix originaux manque. Confirmation d’arrêt et explication avant autorisations restent à traiter dans 8h ; ne pas déclarer la refonte complètement recettée.

Prochain lot 8h / 19h : protection, actions de contrôle partagées, présentation des modules et exceptions sans promesse de sécurité excessive. Puis 8i activité, 8j réglages, 8k–8o, 20/21. Patch global différé ; publication verrouillée.
