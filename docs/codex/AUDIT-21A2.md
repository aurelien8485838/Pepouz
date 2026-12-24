# 21a2 — Analyse et traitement des avertissements Android Lint

## Base et preuve CI

- Branche distante `codex/preparation-1.9.6`, commit `78d456ce87657d5dd3bb04a0718a95427e5e7321`, arbre `5ef367f3e30a0c28497263eb0aef913df96d2c63` vérifiés. [CI 47584087134](https://github.com/aurelien8485838/Pepouz/actions/runs/47584087134), huit jobs actifs réussis, release et maven-checksum-candidate ignorés. Cette preuve concerne **20f2**, pas le delta 21a2.
- Artefact Lint GitHub 15959708045 : SHA-256 `cc9b761a7f7de324bf799c593e2b51270f887a69c3fbe89c2f4e132c72450774` vérifié sur l'archive, contrôle ZIP réussi. Les deux XML debug/release ont exactement les mêmes 40 entrées, toutes Warning, aucune Error. Chaque entrée est conservée et classée dans [LINT-21A2.tsv](LINT-21A2.tsv).
- Base locale 20f2 vérifiée SHA-256, 462 fichiers. Quatre modes exécutables du ZIP (`benchmark-1.9.6.sh`, `benchmark-cache-mixed.sh`, `benchmark-idle-backoff.sh`, `benchmark-rebuild-peak.sh`) normalisés à 100644 comme sur GitHub, sans changement de contenu ni de mode dans le patch. Le PDF historique `docs/branding/CHARTE-V2.pdf` diffère localement ; son blob GitHub `46e1d6673ec26f6237ceed04cb6fdaaf6531ac43` est pris en compte uniquement pour le calcul de l'arbre distant. Le PDF local reste tel quel dans le ZIP et le PDF distant n'est pas touché par le patch. Après ces deux normalisations de comparaison, l'arbre reconstitué correspond exactement à celui du distant.

## Dispositions des 40 avertissements (par variante)

| Catégorie | Nombre | Traitement |
|---|---:|---|
| MissingQuantity | 1 | Ajout de `many` à `ui_security_apps_count`, format numérique et libellé pluriel identiques. |
| SetTextI18n | 1 | `ui_audit_reference_need_test` : le message « Terminez un test complet. » est inchangé, centralisé en ressource Android. |
| UnusedResources : couleurs historiques | 4 | Jeux originaux clair/sombre archivés octet pour octet ; seule `pepouz_status_info_ink`, encore utilisée, reste active aux mêmes valeurs. |
| UnusedResources : textes historiques | 3 | Trois textes sans référence active archivés dans `RETIRED-UI-21A2.xml`, pas de perte de contenu historique. |
| UnusedResources : ressources officielles | 11 | Dix couleurs du pack et expression Indéterminé réservée, toutes verrouillées, conservées. |
| IconLauncherShape | 10 | PNG verrouillés ; lanceurs adaptatifs API26+, masques à vérifier physiquement. |
| IconDuplicates | 5 | Les deux variantes PNG officielles identiques par densité sont maintenues. |
| MonochromeLauncherIcon | 2 | XML API26 sans monochrome, variantes API33 avec monochrome pour les deux identifiants ; recette thème du lanceur ouverte. |
| VectorRaster | 2 | Logos officiels 240 × 64 dp ; minSdk 26, logo Accueil hauteur 44 dp, coût de dessin non mesuré physiquement. |
| ViewConstructor | 1 | Card interne à BrandUi créée par la fabrique Java, jamais par inflation XML ; conserver le constructeur couleur/contexte, pas de constructeur de façade uniquement pour Lint. |

**9 avertissements traités dans les sources, 31 maintenus avec justification ou recette nécessaire.** Ce n'est pas un nouveau résultat Lint : une CI du nouveau commit est nécessaire pour mesurer la disparition effective et détecter tout nouvel avertissement. Aucune suppression de règle, annotation d'ignorance, baseline ou diminution de sévérité Lint. Les 29 fichiers officiels n'ont subi aucune édition. Les 11 anciens fichiers graphiques restent archivés, avec deux jeux historiques de couleurs supplémentaires (manifestes d'empreintes et anciens contrôles de contrastes conservés). Vérification des références Java/XML et absence de recherche dynamique getIdentifier dans le code actif. Aucun changement de fonctionnalité, filtrage, permission, dépendance, signature, version, workflow ou publication.

## Validation de 21a2

- 258 tests Python dans 14 suites (98 UI, 34 confidentialité). Nouveau contrôle des textes et ressources retirées, contrôles historiques maintenus sur les fichiers archivés, contrôle de l'égalité de l'encre d'initialisation active.
- 62 groupes JVM réussis : première exécution interrompue par limite de durée après 45 groupes, relance des 17 restants, code 0. Les tests JVM ne compilent pas les classes Android de présentation.
- Branding : 47 XML, 10 en-têtes PNG, 29 ressources verrouillées comparées octet pour octet au ZIP V2.8 d'origine. Chaîne d'approvisionnement conforme aux contrôles statiques existants. `git diff --check` et relecture du delta, replay sur base locale propre avec calcul d'arbre distant attendu.
- SDK/Gradle/Cargo/ADB non disponibles localement. Pas de nouveau build/Lint, pas de preuve de rendu, signature ou performances Android nouvelle. L'APK de test de la CI 47584087134 reste celui de **20f2**. Ne pas le confondre avec ce delta.

## Suite de qualification

Pousser le patch incrémental uniquement sur la base GitHub exacte après validation par le PO ; relire nouvelle CI/Lint et confirmer le nombre d'avertissements. La recette physique reste ouverte, y compris les masques de lanceur, icônes thématiques, rendu et coût des logos, affichage des messages et pluriels. Portes A-008 Maven, A-014 licences, signature et activation de la cyberprotection spécialisée non résolues. Aucun push ni release. Version 1.9.6/35 conservée.
