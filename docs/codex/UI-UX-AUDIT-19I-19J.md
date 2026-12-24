# Pépouz’ — 19i et 19j : reprise Activité et première refonte Réglages

## Base et périmètre
Base 19h, 432 fichiers, SHA-256 `4a2d41601ade71406fbe5ba80a28c31bf6cf1004db631ee21d4eb0c4673087a2`. Comparaison de chaque fichier de l'archive au HEAD local : identique. Reprise de l'arbre de travail 19i et des journaux existants, sans perte de ses six modifications. Dernier HEAD distant observé lors de 19i : `7422fa9f102dc679fe7c301f8f486ec054b69abd` ; distant et CI non revérifiés dans cette passe. Aucun push.

## Corrections effectives
- 19i : `NetworkDiagnostics.forTunnel()` et `hasTunnel()` distinguent une session observée du diagnostic vide initial. `blockedForUi()` renvoie -1 si absent, sans changement des compteurs bruts. `DnsVpn` crée l'objet marqué à l'établissement du tunnel. Accueil et Activité partagent le même compteur, et le diagnostic passif présente trois compteurs et les détails repliables. Tests ciblés de diagnostic conservés. Aucun changement de logique DNS ni collecte.
- 19j : quatre catégories de réglages (mises à jour, notifications, confidentialité, À propos), cartes `BrandUi` ; actions existantes de vérification et d'installation préservées. Notification : gestion `ActivityNotFoundException` et `SecurityException`, message de récupération. Limites repliables et état restauré. Version réelle et slogan officiel. Huit chaînes ajoutées. Pas de nouvelle préférence ou permission.
- Un test statique historique adapté au déplacement des commandes ; nouveau contrôle des cartes et du traitement d'erreur, sans suppression des assertions de sécurité. Référentiel et feuille de route actualisés.

## Fichiers
Delta cumulatif code/test : `DnsVpn.java`, `NetworkDiagnostics.java`, `MainActivity.java`, `res/values/strings.xml`, `scripts/test-ui-policy.py`, `tests/DiagnosticsTest.java`. Documentation : `docs/codex/ETAT.md`, `FEUILLE-DE-ROUTE.md`, `UI-UX-AUDIT-19I-19J.md`, `docs/ui-ux/SPECIFICATION.md`.

## Validation
Suite `bash scripts/test.sh` exécutée sur l'arbre cumulé (code 0). Toutes les suites `scripts/test-*.py` exécutées (236 tests, dont 76 UI et 34 confidentialité). `check-branding.py` : 29 ressources V2.8 verrouillées et 47 XML. `check-supply-chain.py` : succès. Le test UI est statique, les tests JVM sont des tests sur hôte, pas des essais instrumentés Android. Contrôle du diff et réapplication sur extraction propre, comparaison ZIP et empreintes documentés dans le journal externe.

## Limites / choix d'implémentation
Les catégories, le volet de limites repliable et le choix de conserver les notifications dans Android sont les décisions d'implémentation de cette passe. Aucun sélecteur de thème clair/sombre/système ni réinitialisation globale livré. L'ancien état de mise à jour et les détails techniques existants sont conservés. Les libellés, le rendu des cartes, l'accessibilité et le retour depuis les réglages système doivent être vérifiés sur téléphone. Pas de compilation Android/Rust, Lint, APK ou recette physique : outillage indisponible. Ne pas considérer 8j complètement terminé. 40 choix atelier 7 non confirmés. Prochain 19j2 (thème, options avancées), puis 8k. Version 1.9.6/35 ; publication verrouillée ; patch global différé.
