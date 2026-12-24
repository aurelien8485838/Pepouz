# Pépouz’ — lot 19e : composants natifs partagés, première passe
5 décembre 2026 — candidate 1.9.6 / 35, publication verrouillée.

## Base et preuves
- Trois empreintes de livraison 19d1 vérifiées (ZIP, audit, journal), CRC ZIP sans erreur. Dépôt local synthétique propre initial `94fdab44124fd42a91c3ec7865fa971d7f07eb6a`, sans filiation GitHub revendiquée.
- Branche distante `codex/preparation-1.9.6`, HEAD `7422fa9f102dc679fe7c301f8f486ec054b69abd` revérifié avant modification. CI66 historique réussie (lot 18b), logs et artefacts non réinspectés, aucune nouvelle CI. Comparaison exhaustive des arbres distante/locale ouverte.
- AGENTS.md, feuille de route, état, contrat UI/UX et décisions, charte V2 et audit 19d1 consultés ; code MainActivity, BrandUi, TestCenterActivity, contrôles UI examinés. Les lots 18c–18e et 19a–19d1 sont conservés.

## Défauts et changements
- MainActivity dupliquait le constructeur de cartes et reconstruisait le GradientDrawable lors d'un changement d'état, tandis que le centre d'audit et les options n'avaient pas de surface commune pour les sections dépliées. Les textes courants et la conversion dp étaient également dupliqués.
- `BrandUi.Card` est une LinearLayout native non interactive, avec drawable propre, rayon 16 dp, padding 16 dp, marge basse 8 dp et contour décoratif 1 dp. Le contour utilise 40 % d'opacité du token outline officiel : choix d'implémentation de la bordure discrète, non validé pixel par pixel par le PO. Il ne sert pas à identifier un contrôle. Les boutons conservent leurs contours opaques et focus distincts.
- Les trois cartes d'accueil et les cinq corps de sections repliables (réglages et quatre sections d'audit) réutilisent cette fabrique. Le contenu garde le même parent logique et ordre ; aucun nouveau clic, geste ou changement de visibilité. La marge haute des corps est 4 dp. Les dimensions sont adaptatives en hauteur, pas de limites ajoutées. Le padding supplémentaire réduit la largeur utile des sections : vérifier sur écran étroit et grandes polices.
- Le changement de fond du héros conserve la même instance de drawable et modifie uniquement le remplissage quand le rôle change ; contour et padding restent. Resolver HomeUiState, familles de mascotte, couleurs sémantiques, libellés, état cyber, compteur et cadence inchangés.
- `BrandUi.text` et `BrandUi.dp` partagés entre les deux activités ; taille en sp, alignement, couleur, padding vertical historiques conservés. Les titres, textes sensibles, spinners et dialogues spécialisés restent natifs et ne sont pas refondus ici.
- Boutons : rôles PRIMARY, SECONDARY, DESTRUCTIVE ; compatibilité de l'ancienne signature booléenne, hauteurs, rayons, états désactivés, ripple, focus et icônes conservés. Le seul nouveau raccordement destructif est l'action existante `endurance_clear` (rouge et contour rouge, fond surface). Confirmation, garde d'opération et traitement `confirmClearEndurance` inchangés. Aucun style destructif ajouté aux actions ordinaires. Le style tertiaire et les nouveaux glyphes ne sont pas intégrés dans ce lot ; à traiter selon les usages réels pendant la navigation/refonte.
- Aucun changement des chaînes, ressources de marque, moteur, réseau, stockage, permissions, dépendances, version, workflow, publication. Delta de trois Java Android, tests statiques et documentation.

## Validation exécutée
- Java 21.0.12.1, cible 17 : `bash scripts/test.sh` complet, code 0 ; HomeUiStateTest 202 assertions, CyberSelfTestTest 42. Ne compile pas les activités Android.
- Python 3.13.5 : 14 suites, 210 tests réussis, dont 50 UI (47 historiques, 3 nouveaux). Les assertions de construction de carte/contour ont été ajustées pour tester le nouveau point d'implémentation, sans retirer le contrôle des dimensions ni des fonctions.
- Contrastes calculés (error/surface) : clair 6,536:1, sombre 8,974:1 ; texte désactivé sur fond historique 7,094:1 et 10,241:1. Le contour décoratif des cartes n'est pas une cible interactive. Branding 30 XML/15 en-têtes PNG et supply-chain 27 références/6 actions épinglées/44 paquets réussis.
- Diff, application sur base propre et contrôle ZIP consignés dans le journal externe.
- Pas de Gradle/SDK/NDK/Cargo/ADB disponibles, pas de compilation Android/Rust/JNI, Lint, nouvelle CI ou recette physique. Aucune mesure de gains CPU/mémoire ; l'absence de reconstruction du drawable est une observation du code, pas un benchmark. Contrôler notamment le rendu du contour, la largeur des sections, l'état désactivé, le focus, TalkBack, les grands caractères, la rotation et l'effacement avec annulation/confirmation. Les 40 choix de l'atelier 7 demeurent proposés, les 36 choix originaux de l'atelier 1 non récupérés. Gris de pause non approuvé.

## Suite
19e : première passe de composants natifs livrée localement ; recette visuelle et composants spécifiques restent ouverts. 19f : navigation inférieure à quatre onglets, avec inventaire des actions, maintien des états, retour système, rotation et gardes d'accès avant de réorganiser les écrans. Pas de navigation factice ni dépendance ajoutée. Patch global différé, publication verrouillée.
