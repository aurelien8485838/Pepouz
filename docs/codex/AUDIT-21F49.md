# Audit 21f49 — maintenance signée

Base 21f48 : sept SHA-256 vérifiés. Jalon 1 sur 4. Consolidation des modifications récupérées de la session précédente, sans prétendre avoir exécuté une nouvelle suite complète dans cette session. Derniers journaux locaux : final2-general (0), final3-exp (0), final2-static (contrôles réussis), static-privacy-final (50/50). Le premier essai final2-exp (1) est conservé dans le journal pour transparence ; le dernier final3-exp réussit après correction du montage de test. Le journal général précède la correction du montage expérimental ; la validation expérimentale finale couvre cette correction.

## Delta
- RefreshPlan : échéance de chevauchement indépendante et marge de 6 h 15. Android peut différer le job.
- RefreshJob : initialisation avant sélection de source, maintenance des deux familles, annulation et erreurs non assimilées à un succès.
- Rules : chargement à froid, dates indépendantes, refus des téléchargements/publications historiques en mode signé ; seules les exceptions explicites locales survivent à la migration.
- RuleRuntime : contrôle de configuration, choix demandé/appliqué, manifeste courant et renouvellement authentifié.

## Preuves
76 assertions RefreshPlan, 102 RulesSignedMaintenance (nombre final, pas 103), 15 cold maintenance, 11 signed reload, 8 × 101 RulesPrestart et 3 × 8 persistance, 88 boot, 50 confidentialité ; 102 UI, 14 CI statique, 9 supply-chain et 29 ressources branding dans les journaux antérieurs du même lot. Aucun build Android ni résultat physique. Aucun endpoint réel ni ancre publicitaire activés ; snapshot cyber expire le 13/12/2026. Mode Android historique. CI distante stable ne valide pas ce delta ; aucun push.

## Suite
Conserver P56/M39/E10/V7. Qualifier les sources, ancres distinctes et hébergement ; H4/H5, rapports consentis et APK restent ouverts. Quatre jalons inchangés. Publication verrouillée. Version 1.9.6/35.
