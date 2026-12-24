# Pépouz’ — référentiel graphique officiel V2.8

Autorité : mandat explicite du Product Owner du 5 décembre 2026 et archive `Pepouz-preintegration-V2.8.zip`. Cette identité remplace V2 pour les aspects graphiques et commerciaux uniquement. Le code, les décisions structurelles et les contraintes de sécurité restent en vigueur. Les documents et ressources V2 historiques sont conservés sans les présenter comme actifs.

- Nom commercial exact : Pépouz’ (accent aigu, apostrophe ASCII finale ; apostrophe échappée dans strings.xml).
- Slogan : « Naviguez l’esprit tranquille. »
- Logotypes : `drawable/pepouz_brand_logo.xml` et `drawable-night/pepouz_brand_logo.xml` ; accent aigu et apostrophe #14B8A6 dans les deux. Tracés inchangés.
- Palettes : `tokens.json` dérivé des deux XML officiels actifs `values*/pepouz_colors.xml`. Les noms historiques des tokens sont conservés pour ne pas casser les composants. Turquoise de marque #14B8A6 ; bleu nuit #0B2545. Les couleurs de texte et d'action ne sont pas nécessairement les couleurs de l'emblème.
- Lanceur : vecteurs officiel foreground et monochrome, arrière-plan officiel bleu nuit, variantes XML API26+ et API33+, PNG des cinq densités, IDs mipmap historiques inchangés.
- Les six pictogrammes sont des ressources exactes du pack, pas un redessin. Voir `preview/planche.png`, `preview/reference-validee.png`, `preview/svg/` et `ressources-verrouillees.json`.

| Pictogramme | Couleur | États réels associés |
|---|---|---|
| Actif / active | #14B8A6 | ACTIVE uniquement |
| Vigilance / warning | #F59E0B | DEGRADED, DNS_OUTAGE, DNS_OUTAGE_UDP_ONLY |
| Incident / error | #DC2626 | INCIDENT |
| Désactivé / disabled | #64748B | PAUSED |
| Initialisation / initializing | #2563EB | STARTING, RECONNECTING, TRANSITION |
| Indéterminé / unknown | #64748B | Réserve, aucune condition moteur ajoutée |

Le mapping provient de `correspondances.json`, confirmé par AUDIT-V2.6. Il remplace la classification visuelle antérieure des interruptions DNS (rouge -> orange). Les titres et détails techniques restent distincts et le prédicat `warning()` et le resolver n'ont pas changé. Pas de score arbitraire, pas de protection complète revendiquée. Le logotype et l'icône de lancement restent des identifiants de marque statiques, distincts du statut dynamique.

## Implémentation 19-BR1

Les 29 fichiers d'overlay ont été individuellement identifiés, vérifiés SHA-256 et intégrés sans édition. Le générateur historique ne doit pas être exécuté sur 19f ni sur les lots suivants ; ses ancres et hashes visent le distant antérieur. Raccordement Java adapté en place sur 19f, deux cartes Accueil/Protection synchronisées depuis le même état, même format 64 dp ; les deux images sont décoratives pour TalkBack, les libellés accessibles sont conservés, images détachées à onStop, pas de nouveau polling. Typographie système, dimensions et quatre onglets conservés. Une partie des textes visibles et la ressource app_name sont migrées ; voir inventaire résiduel dans l'audit.

## Contraste et recette

Contraste minimal mesuré des associations texte de statut/fond : 6,47:1 ; des associations de texte principales : 4,88:1. L'orange et le turquoise des emblèmes sur blanc ont respectivement 2,15:1 et 2,49:1, et certains contours sur surface sombre sont sous 3:1. Les ressources artistiques ne doivent pas être modifiées sans arbitrage explicite du PO. Les visages bleu nuit sur fond blanc ont un contraste élevé ; le texte reste le moyen explicite de transmettre l'état. Ne pas prétendre à une certification d'accessibilité. Tester masques de lanceur, écran système de démarrage, thèmes, petits écrans, tailles de caractères, TalkBack, rendu des glyphes, rotation et retour, après compilation. Aucune animation ajoutée dans ce lot.

Référence détaillée : [audit BR1](../../codex/BRANDING-AUDIT-19-BR1.md), [contrat UI/UX](../../ui-ux/SPECIFICATION.md) et [feuille de route](../../codex/FEUILLE-DE-ROUTE.md).

## Mise en œuvre 19-BR2 — rédaction
Le PO demande un style simple, bref, clair et adapté aux néophytes. Les titres des états gardent leur sens réel et les détails utiles restent accessibles. Notifications, titres de diagnostics et rapports spécialisés utilisent le nom officiel ; aucun changement d'artwork. Les anciens noms de fichiers, User-Agent, package et identifiants de protocole sont conservés pour la compatibilité. Voir [audit BR2](../../codex/BRANDING-AUDIT-19-BR2.md).

## Mise en œuvre 19-BR2b / début BR3
Messages dynamiques de mise à jour, sécurité et audit clarifiés, libellés techniques historiques des rapports conservés. `ic_pepouz_home` utilise le token de thème, trait 1,8 dp ; `ic_pepouz_notification` utilise le contour monochrome officiel seul, sans expression et sans couleur d’état. Les 29 assets verrouillés ne changent pas. Recette des glyphes et démarrage à réaliser. Voir [audit BR2b](../../codex/BRANDING-AUDIT-19-BR2B.md).

## Mise en œuvre 19-BR3a — démarrage et glyphes
Le thème de démarrage du lanceur réutilise le logotype verrouillé sur API 26–30 (240 × 64 dp), et l’icône adaptative officielle avec l’écran système sur API 31+. Aucun délai artificiel ni activité supplémentaire ; thème normal restauré avant création de l’interface. Les sept glyphes fonctionnels de 24 dp suivent le trait arrondi de 1,8 dp ; Protection est neutre (sans coche) et Sites à autoriser réutilise Filtrage. Aucun changement aux 29 fichiers officiels. Recette du démarrage, masques, thèmes et glyphes ouverte. [Audit BR3a](../../codex/BRANDING-AUDIT-19-BR3A.md).


## Mise en œuvre 19-BR3b — dialogues et contrôles natifs
Thèmes Material natifs des AlertDialog, clair/sombre, surface et accents V2.8 ; boutons textuels non forcés en capitales, minimum 48 dp. Deux confirmations destructives de l’endurance utilisent la variante positive rouge uniquement. Remplacer explicite l’action ; les protections et l’annulation restent inchangées. Champs d’exceptions, notes et consentement minimum 48 dp. Les couleurs de texte actives sur surface ont un contraste calculé de 4,88:1 minimum ; contours de contrôle 4,49:1 minimum sur les fonds contrôlés. Les états désactivés sont atténués, non inclus dans cette mesure de contraste actif. Aucun asset verrouillé retouché. Pas de redessin de fenêtre ni remplacement de dialogue système. Recette réelle : voir [audit BR3b](../../codex/BRANDING-AUDIT-19-BR3B.md).

## Mise en œuvre 19-BR4 — séparation des ressources historiques
Les onze fichiers graphiques V2 non référencés (trois anciens vecteurs de lanceur, trois anciens vecteurs de statut, cinq PNG) sont conservés sans changement dans `legacy-android-res/`, hors du répertoire Android `res`. Le manifeste `SHA256.json` fixe leurs empreintes ; le contrôle de branding refuse leur réintroduction ou une référence active. Les tokens historiques encore nécessaires ne sont pas renommés. Le registre de décisions reste historique et la spécification active ne contient plus d'instruction d'utiliser les anciens logos. Les 29 ressources V2.8 ont été comparées au pack original. Les tests de contraste et la recette physique restent distincts. Aucune nouvelle décision artistique. [Audit BR4](../../codex/BRANDING-AUDIT-19-BR4.md).


## Qualification 21a2 — ressources historiques inutilisées
Les deux fichiers originaux de couleurs de statut V2 sont conservés sans changement dans `legacy-android-res/values*/pepouz_status_colors.xml`, avec empreintes SHA-256 ; seules les quatre couleurs devenues inutilisées sont retirées des ressources actives, l'encre d'initialisation conservant ses valeurs. Les tests historiques de contraste portent toujours sur les jeux complets archivés. Les 29 fichiers V2.8 verrouillés restent inchangés, dont la palette complète et le pictogramme Indéterminé. Les avertissements de taille vectorielle, masques et monochrome sont documentés dans [l'audit 21a2](../../codex/AUDIT-21A2.md), à qualifier physiquement, sans suppression de règle Lint.
