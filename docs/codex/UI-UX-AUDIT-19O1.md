# Pépouz’ — 19o1 / 8o : intégration et finitions ciblées

## Base et autorité

Archive 19n : 443 fichiers, SHA-256 `0f07c9eda3aa316509dd4ea0746d5b3fb6099c453ec7cd4446a2fe0b8e37da73`. Les trois empreintes du manifeste 19n ont été vérifiées. Base Git locale synthétique, import propre HEAD `92c3e26be5eb763000f18643501b15558a837e57`, sans distant configuré. Branche distante `codex/preparation-1.9.6` vérifiée en lecture seule : `7422fa9f102dc679fe7c301f8f486ec054b69abd` ; la CI de ce commit historique n'est pas une preuve de compilation du delta local. Aucun push, aucune release. Version 1.9.6/35 et package `fr.pepouz.app` conservés. Références : AGENTS.md, ETAT, feuille de route, SPECIFICATION et INTEGRATION V2.8 ; aucune modification d'artwork ni arbitrage des 40 choix non confirmés de l'atelier 7.

## Contre-audit ciblé et corrections

| Périmètre inspecté | Constat source et correction |
|---|---|
| Accueil / Activité | Compteur commun de tunnel, absence distincte du zéro, aucune collecte ajoutée. Le texte « Le compteur peut être remis à zéro » pouvait évoquer une commande inexistante : remplacé par « Chaque session a son propre compteur », conforme à la création d'un objet NetworkDiagnostics par tunnel. |
| Protection / Réglages | L'onglet et le volet À savoir étaient restaurés, mais pas le volet VPN, déclaré comme variable locale. MainActivity conserve maintenant la référence du volet VPN et restaure son booléen dans le Bundle. Aucun changement de préférences persistantes, règles, permissions ou moteur. |
| Activité / diagnostic | Le bouton désactivé pendant la mesure PSS n'expliquait pas cette attente. Libellé « Préparation du diagnostic… » dès le départ, puis rétablissement du libellé et de la disponibilité à la livraison UI valide. Les gardes de génération, d'onglet, de pause et de destruction restent en place, et les mesures existantes restent inchangées. |
| Accueil / Réglages, vérification APK | Une RuntimeException non traitée en dehors des contrôles internes de Updates.ready pouvait empêcher la remise à disposition des deux boutons. Le worker traite ce cas en refusant la validation, rend les commandes disponibles et signale l'échec seulement sur l'écran encore valide. Le dialogue d'autorisation d'installation revalide aussi le cycle de vie, le jeton et l'onglet lors du clic. Updates.java, ApkProvider, la validation de signature, de version, d'empreinte et le verrou de release ne changent pas. |
| Design System / navigation / animations | Lecture des composants et des gardes : cartes, tailles tactiles, quatre destinations, deux dispositions, animations finies et annulées hors écran ; pas de refonte supplémentaire sans preuve de défaut physique. |
| Branding / notifications / diagnostics secondaires | Contrôle des références et des ressources : les 29 fichiers d'overlay correspondent octet pour octet au pack original. Aucun texte commercial actif avec l'ancien nom détecté par recherche ciblée (un commentaire Java historique reste sans effet). TestCenterActivity, SecurityDiagnosticActivity, Notifications et ressources verrouillées inchangés durant ce delta. |

## Fichiers et portée

`MainActivity.java`, `values/strings.xml`, `scripts/test-ui-policy.py`, `docs/codex/ETAT.md`, `docs/codex/FEUILLE-DE-ROUTE.md`, `docs/ui-ux/SPECIFICATION.md`, présent audit. Deux chaînes ajoutées, une corrigée ; trois contrôles UI statiques ajoutés, un contrôle textuel historique adapté au nouveau libellé sans supprimer ses exigences. Aucun fichier de production hors MainActivity et strings.xml modifié, aucun fichier supprimé, aucune dépendance ni permission nouvelle. Aucun nouveau thread, polling, stockage durable ou trafic introduit. Les exceptions d'installation restent bloquantes, jamais assimilées à une validation réussie.

## Validation réellement exécutée

- `bash scripts/test.sh` : code 0, suite JVM complète ; tests moteur, diagnostics, sécurité, navigation et apparence compris. Cette suite ne compile pas les activités Android.
- 14 suites `scripts/test-*.py` : 250 tests réussis, dont 90 UI statiques, 34 confidentialité, 9 supply-chain ; voir journal. Les trois nouveaux tests inspectent l'ordre des instructions et les gardes source, pas leur exécution sur Android.
- `python3 scripts/check-branding.py` : succès (47 XML, 10 en-têtes PNG, 29 ressources verrouillées, 11 ressources historiques isolées, contrastes calculés). Comparaison directe des 29 fichiers d'overlay avec le ZIP V2.8 : tous identiques.
- `python3 scripts/check-supply-chain.py` : succès (27 références d'actions, 6 actions épinglées, 44 paquets registre).
- Contrôles d'archive, delta Git et réapplication sur extraction propre consignés dans le journal externe.
- Outillage local : javac disponible, pas de Gradle, SDK Android/adb ni cargo détecté. Pas de compilation Android/Rust/JNI, Lint, nouvelle CI, mesure physique ni APK revendiqué.

## Écarts et portes de sortie encore ouverts

Le lot 8o n'est pas clôturé globalement. L'éditeur des sites à autoriser reste un champ multiligne historique ; le passage en liste individuelle avec ajout, suppression confirmée, conservation des entrées historiques et validation complète doit être traité avec les règles et tests existants. L'historique journalier et les graphiques ne sont pas simulés ni introduits par collecte implicite. Les tests spécialisés conservent des détails techniques, avec une dernière relecture à faire. La réinitialisation globale des réglages n'est pas implémentée, ses effets doivent être délimités et validés ; aucune commande factice. Les 36 décisions initiales restent non détaillées et 40 propositions d'accessibilité ne sont pas approuvées en bloc. L'état Indéterminé reste réservé. Les contours des emblèmes sous 3:1 sont documentés et les assets ne doivent pas être retouchés sans décision du PO.

Recette à exécuter sur Android : rotation et changement de thème avec volets ouverts/fermés et onglets conservés ; navigation pendant une vérification d'installation, refus/échec de validation et refus d'autorisation ; diagnostic avec/sans session, pause, résultat obsolète, lecture TalkBack des commandes et taille 200 % ; rendu des quatre écrans, thèmes, petits écrans et paysage, animations et économie d'énergie ; tests réels TUN, IPv4/IPv6 UDP/TCP, repli, règles et exports. CI d'un SHA consolidé exact, compilation Android/Rust/JNI, Lint et recette de performance restent obligatoires avant une livraison finale.

Prochain : 19o2 — éditeur des exceptions et dernières lacunes UI/UX contrôlables sur les sources, puis audit 20 et recette 21. Patch global différé. Publication verrouillée.
