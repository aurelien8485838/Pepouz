# Pépouz’ — Lot 20b2 : cycle de vie du centre de tests

## Base et périmètre
Les trois empreintes du manifeste 20b1 ont été vérifiées. Base locale de 447 fichiers. Le dernier distant constaté au lot 20b1 est 475eb98d5fbdeff6102dc765028e241594ee89ff, CI 47577283343 réussie pour le patch global 19o2 seulement ; pas de nouvelle interrogation distante ni d'inspection des artefacts durant cette passe.

## Corrections
- TestCenterActivity : la préparation de rapport dispose d'une référence de thread détenue sur le thread UI, interrompue en onPause et onDestroy. Vérification coopérative avant et après préparation ; sortie nulle en cas d'interruption constatée. Le verrou REPORT_PREPARATION reste détenu jusqu'au finally du travail. Le jeton reportGeneration et les gardes de visibilité restent inchangés. Référence effacée au retour UI ou au démarrage impossible. Aucun changement de l'écriture explicitement autorisée via ReportIo ni du parcours de consentement.
- Campagne : collecte du résultat avant libération du verrou CAMPAIGN, publication UI après celle-ci, y compris dans le chemin d'erreur interne traité. Garde d'annulation tardive et invalidation à la destruction conservées. Pas de changement de la politique des campagnes lors d'une simple mise en arrière-plan.
- Dialogue de comparaison : effacement de la référence à la fermeture seulement si elle désigne toujours le même dialogue.
- Aucune modification du moteur VPN/DNS, du format de rapport, des permissions, des dépendances ou des ressources artistiques. Version 1.9.6/35 et verrou de publication conservés.

## Preuves
Suite JVM complète code 0 ; quatorze suites Python 254 tests dont 94 UI statiques et 34 confidentialité, branding (47 XML, 29 ressources verrouillées) et supply-chain réussis. Une nouvelle régression statique couvre annulation de préparation, maintien du verrou, ordre de livraison de campagne et libération du dialogue. Diff Git vérifié. Les tests hôte ne compilent pas TestCenterActivity : compilation Android, Lint, instrumentation, mesure de mémoire et recette physique du delta restent ouvertes. Interruption non garantie au milieu de la compression ou d'un appel Android ; elle évite la publication obsolète, ne garantit pas une sortie immédiate. Les campagnes restent autorisées en arrière-plan conformément au comportement existant ; pas de changement de politique implicite. Imports : comportement existant préservé.

## Recette à exécuter
Préparer TXT/ZIP/portable puis quitter, tourner l'écran, revenir ; vérifier absence d'aperçu obsolète et rétablissement des commandes après fin réelle. Tester annulation en fin de campagne et nouvelle campagne, erreur interne, fermeture répétée du dialogue de comparaison, import interrompu, enregistrement déjà autorisé après sortie. Mesurer PSS et durée sur téléphone. Suite : audit de coût, performances et mémoire ; patch suivant différé.
