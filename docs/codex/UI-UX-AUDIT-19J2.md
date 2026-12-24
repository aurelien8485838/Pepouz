# Pépouz’ — 19j2 : préférence d’apparence

Base : archive 19j (433 fichiers), empreintes du ZIP, audit et journal vérifiées. Dépôt local isolé, HEAD de travail créé à partir de cette archive. Distant non revérifié ; aucune écriture distante. Version 1.9.6/35, publication verrouillée.

## Correction effective
Apparence : choix natif exclusif Comme le téléphone / Clair / Sombre, sélection préremplie, Annuler sans écriture, Appliquer seulement si changement. Préférence privée `pepouz_appearance/mode` séparée des données VPN ; valeur absente, invalide ou type incompatible => SYSTEM. Application avant accès aux ressources par la classe commune aux deux activités, surcharge de configuration limitée au mode nuit ; SYSTEM ne surcharge rien. Recréation de MainActivity et restauration de l’onglet/volet via mécanismes existants. Aucun changement de thème global Android, moteur, permission, dépendance, ressource verrouillée ou données historiques. Pas de reset global sans inventaire des effets et accord.

## Fichiers
AppearanceMode.java, AppearancePreferences.java, SecurityDiagnosticActivity.java, MainActivity.java, strings.xml, AppearanceModeTest.java, scripts/test.sh, scripts/test-ui-policy.py ; documentation ETAT, FEUILLE-DE-ROUTE, SPECIFICATION et présent audit.

## Validation
238 tests Python (78 UI statiques, 34 confidentialité), branding (29 ressources verrouillées, 47 XML), supply-chain réussis. JVM : compilation hôte du noyau et nombreux tests réussis, dont AppearanceMode 30 assertions, HomeUiState 202, MainTab 19 ; suite générale interrompue par limite d’exécution après AuditAppExclusionTest, non certifiée complète. Voir journal. Android SDK/Gradle/Cargo/ADB non disponibles ; pas de compilation Android/Rust/Lint ni tests physiques.

## Recette ouverte
Vérifier API 26/31/35, changement clair/sombre et retour système, relance après arrêt processus, changement du thème du téléphone en mode système/forcé, rotation et taille de police, dialogues et centre de tests, restauration onglet et défilement, continuité VPN, aucune duplication de mise à jour. La préférence est appliquée aux activités, pas à la fenêtre de démarrage système avant leur création : décalage possible entre splash et thème choisi. Écriture SharedPreferences asynchrone ; persistance après arrêt brutal à vérifier. Pas d’affirmation de conformité visuelle avant recette. Prochain : 8k interfaces transversales ; finir contrôles JVM manquants et recette d’apparence. Patch global différé.
