# Audit — maintenance automatique avant version finale (21/12/2026)

Base exacte : 5b4db8cc41be9f66893b6c281cb50e4c5537057b (CI736, neuf jobs verts).

## Corrections groupées
- Reçu de contrôle signé Ads : l'horodatage n'est affiché que si sa séquence correspond à la génération active et si la date n'est pas future. Un contrôle authentifié inchangé rafraîchit l'interface sans annoncer un téléchargement ou un changement de règles.
- L'échec d'une maintenance signée est enregistré indépendamment du dernier reçu et force la prochaine tentative à ne pas être coalescée. Effacement lié à la persistance du nouveau reçu. Annulation explicite non assimilée à un échec réseau.
- Les métadonnées APK restent vérifiées ; le transfert est conditionné à un réseau actif non facturé au moment de débuter. Pas de nouvelle permission. Une bascule de réseau pendant le transfert reste à qualifier.
- Texte d'information cohérent avec la planification, sans garantie de fréquence Android. Pas de changement de clés, filtre, tunnel, version ou publication.

## Vérification
- Contrôle statique de régression UI/maintenance : 1 test local réussi ; git diff --check propre.
- Sept assertions JVM ajoutées à RefreshPlanTest. JDK compilateur absent localement ; suite JVM, Lint, compilation Android et tests réseau à vérifier en CI.
- Restent obligatoires : mesure physique G3→G4, reprise après perte réseau, rejet de manifestes invalides, distinction Security distant/local, mise à niveau signée, endurance et multi-appareils. Aucun résultat de recette ou autorisation de publication déduit de ce lot.

## Reprise après CI737

CI737 (50764810472) : deux échecs de test de l'overlay de préparation privée liés au libellé obsolète, audits licences/dépendances réussis, build non lancé. Contrat textuel exact synchronisé, test de refus d'un libellé non revu ajouté. Retour de l'échec de maintenance dans le calcul de rattrapage au redémarrage, statuts de planification indépendants par tâche, sans confusion avec un reçu authentifié. 5 tests de préparation privée et 1 test de politique UI réussis localement, diff propre, compilation Java/Android et suite complète attendues. La branche de qualification Pépouz’ Filter Lab `codex/filter-lab-final` (692bc4e, CI72 réussie) reste distincte ; pas de déploiement G4.

## Reprise après CI738

CI738 (50766079031, 08fd5a0) : sept jobs verts, arrêt du job Android lors de `RulesSignedMaintenanceTest` sur un double qui refusait le nouveau champ d'échec. Le double reste restrictif : seules les deux clés d'échec sont admises en lecture/écriture asynchrone, l'effacement doit être atomique avec le reçu signé. Les régressions vérifient la conservation du reçu et de l'index lors d'une panne, la récupération après une vérification trop récente, le non-retéléchargement d'un corps inchangé et l'absence de faux succès à l'annulation. 155 assertions locales réussies sur les fichiers exacts (Java 21, source/cible 17, sans ct.sym 17). CI Android et recette physique encore requises. Aucun changement de code production, de version, de confiance ou de déploiement.
