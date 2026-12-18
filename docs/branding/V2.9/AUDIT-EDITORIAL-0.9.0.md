# Pépouz’ 0.9.0 — audit éditorial et préparation d’intégration

18 décembre 2026. Base source : b9fa097f1267da6a54409f32e43fc1410fa1340d, arbre b1a2a35a35b34c07708a34409a0ac10598eeea01, plus correction locale approuvée du sourire d’initialisation. Le candidat signé CI669 (2.0.0, code 36) reste inchangé et privé.

## Périmètre et méthode

- Lecture des 311 chaînes de `app/src/main/res/values/strings.xml` et du pluriel (3 variantes) : 314 lignes de revue, une décision ou une proposition par identifiant/quantité.
- Recherche des références textuelles `R.string` et `@string` dans les sources Android main, debug et ressources/manifestes ; absence de référence statique n'est pas preuve d'inutilisation (overlays, ressources dynamiques, tests).
- Inventaire lexical de 2 101 occurrences de littéraux chaîne dans 72 fichiers Java de production. Les commentaires usuels et chaînes échappées sont traités par le scanner. Ce n'est pas une analyse AST/de flux ni un inventaire exhaustif des textes générés dynamiquement ou des messages du système Android.
- Lecture des circuits qui déterminent les états, notifications, première ouverture, sécurité, rapports, réglages, vérification des mises à jour et construction du candidat. Les formats de preuves, noms de ressources, licences et clés techniques ne sont pas renommés.
- Les sources debug de recette et les messages techniques du moteur natif ne sont pas destinés à la nouvelle interface de production ; ils doivent rester distincts. Aucune modification du moteur.

## Résultat de la matrice

| Classe | Nombre |
|---|---:|
| Conserver (y compris les 3 variantes du pluriel) | 197 |
| Reformulation proposée | 53 |
| Intégration contextuelle (ressources partagées, variantes, précautions) | 43 |
| Décision validée directement applicable | 21 |
| Total | 314 |

Les nombres sont des classes exclusives de la matrice, non un nombre de modifications Android exécutées. Les 43 lignes contextuelles peuvent contenir des formulations explicitement validées mais nécessitent un changement de présentation ou une séparation des usages. Les 53 nouvelles reformulations ne sont pas encore validées explicitement. Les paramètres de formatage Android repérés ont été comparés avant/après. Le signe % de « 100 % gratuit » n'est pas un argument de formatage.

## Points critiques

1. **États fidèles à la réalité.** Le texte « Pépouz’ vous protège » doit être réservé au fonctionnement confirmé des deux couches. Ne pas modifier le calcul de `HomeUiState`. Le code `MainActivity` rend actuellement invisible le sous-titre normal dans certaines conditions, et masque celui de l'état partiel : le modèle UI doit rendre les nouveaux sous-titres visibles, sans masquer les exclusions, la non-confirmation, l'expiration des filtres ou les incidents DNS/TCP. Créer un état d'arrêt durable distinct de la pause. La récupération et l'activation sont distinctes des états confirmés. Un bouton « Activation en cours… » ne déclenche pas une nouvelle action ; rendre indisponible pendant la transition appropriée. Les actions « Réessayer » et « Vérifier la protection » devront appeler un parcours sécurisé cohérent avec l'état en question, sans assimiler réessai à pause. Le bouclier bleu souriant est déjà modifié localement.
2. **Notifications.** `DnsVpn.tunnelNotification` utilise le nom d'application en titre et une chaîne partagée comme message ; `notificationIcon` distingue cinq glyphes. Créer des couples titre/message distincts, appliquer les sept glyphes validés, distinguer démarrage, pause, arrêt et indéterminé lorsque l'état est prouvable. Garder la notification de service Android nécessaire et ses conditions réelles. Un arrêt durable ne doit pas simuler une notification de service VPN active. Respecter les réglages Android et éviter les alertes répétitives. La mise à jour disponible n'est annoncée qu'après la vérification effective.
3. **Compteurs.** La ressource contenant `%1$,d` doit conserver ce paramètre ; séparer le montant du libellé « Blocages effectués ». Le cumul de l'accueil compte les décisions de blocage DNS publicitaires et de suivi, pas toutes les menaces ni les publicités retirées. Les statistiques de session du diagnostic ne partagent pas nécessairement ce périmètre ; afficher une donnée manquante comme indisponible, jamais comme zéro. La page Activité actuelle n'affiche pas l'ensemble de la maquette : réutiliser les mesures effectivement disponibles, ne pas ajouter de compteurs hypothétiques ni de rafraîchissement permanent.
4. **Bienvenue et consentement.** `showWelcome` ferme aujourd'hui la boîte de dialogue sans démarrer le parcours d'activation. Le nouveau bouton « Activer ma protection ! » doit appeler le parcours normal avec autorisation Android, seulement à la première ouverture volontaire. La présentation réouverte depuis l'aide ne doit pas modifier l'état du VPN. Conserver les limites dans le consentement ou les détails accessibles, même si elles ont été retirées de la bienvenue. Le moteur filtre les connexions DNS prises en charge ; il ne détecte pas les infections ou APK malveillants. La rédaction demandée « applications et sites malveillants » reste enregistrée, mais une précision de périmètre est recommandée ; la protection ne doit pas être présentée comme une analyse antivirus.
5. **Confidentialité.** L'application ne journalise pas l'historique de navigation ; la résolution DNS externe implique la transmission nécessaire de noms de domaine aux fournisseurs. Conserver leur identification et leurs propres règles de confidentialité dans les détails. Les rapports locaux et le brouillon de signalement volontaire constituent des flux distincts. Ne pas promettre « aucune donnée transmise ».
6. **Consentements et exceptions.** Les deux confirmations d'exclusions utilisent un bouton commun dans le code : séparer les libellés validés. Adapter le singulier/pluriel au nombre réel de choix. Le filtre publicitaire demeure indépendant du filtre de sécurité lorsqu'un domaine est autorisé en exception de sécurité. Conserver les avertissements sur VPN permanent et blocage hors VPN, sans inciter à désactiver une protection système. La fenêtre « Installer la mise à jour ? » doit apparaître seulement après contrôle de signature, identité, version et APK, jamais au simple téléchargement.
7. **Tests.** Conserver la distinction entre tests automatiques locaux, vérifications réseau consenties, contrôles déclarés manuellement, observations passives, comparaison et endurance. Le texte de consentement historique « deux requêtes » ne couvre pas forcément l'ensemble de la campagne réseau de TestCenterActivity : décrire les requêtes prédéfinies et fournisseurs effectivement sollicités avant toute exécution. Ne pas présenter une recette hors TUN comme preuve du passage dans le VPN. Ne modifier aucun identifiant PASS/FAIL/SKIP/WARN/INFO ni format de rapport. « À vérifier » est une présentation de résultat non confirmé, pas un FAIL converti en PASS ; conserver les déclarations manuelles comme telles. L'endurance 24 h reste différée.
8. **Version et mises à jour.** L'overlay privé et les scripts de signature/contrôle sont épinglés sur 2.0.0 / code 36 et sur trois phrases en français. Préparer 0.9.0 avec code interne supérieur (37 proposé), conserver le paquet et la clé officielle. Le comparateur de version de `UpdatePolicy` refusera 0.9.0 comme mise à jour de 2.0.0 selon son ordre sémantique : pour le passage privé depuis CI669, prévoir installation locale contrôlée et vérification Android du code/certificat, sans assouplir les protections contre le retour de version. Les preuves historiques et les scripts CI669 doivent continuer à cibler l'APK exact. Ne pas activer les workflows de publication.
9. **Graphisme et navigation.** Mettre en œuvre la palette Céladon avec contrastes contrôlés et états identifiables aussi sans couleur ; garder le logo original, les icônes de lanceur, l'identité et les notices de licences. Le verrou branding V2.8 interdit des modifications directes non revues : créer le référentiel d'exception explicite 0.9.0 et actualiser les tests liés à l'ancienne disposition. Conserver création différée des vues secondaires et accès aux fonctionnalités avancées. Aucun nouveau SDK graphique requis par le style Material Design.
10. **Libellés hérités.** Les textes « version d’essai », « recette », « qualification en cours » ne doivent pas apparaître comme statut normal d'un moteur qualifié. Les avertissements propres au candidat privé restent indispensables, ainsi que l'attribution AdAway, les notices des composants tiers et les limites de fonctionnement. Ne pas supprimer les libellés des variantes expérimentales ni les mentions publiques de licence.

## Littéraux inscrits dans le code

Inventaire lexical complet des chaînes Java de production : 1 184 littéraux techniques ou libellés courts, 511 candidats texte technique/rapport/exception, 406 candidats interface/rapport d'après la classe et le contenu. Les catégories sont des indices de revue, pas une preuve d'affichage. Chaque ligne conserve chemin, ligne source et contenu exact. Les principaux textes directement exposés à l'utilisateur ont été examinés dans MainActivity, TestCenterActivity, SecurityDiagnosticActivity, MemoryProbe, EnduranceProbe, AuditCampaign, RefreshJob, Updates, DnsVpn. Les contrôles et les données de rapport doivent conserver leur sémantique.

| Source | Texte ou groupe concerné | Proposition / décision |
|---|---|---|
| MainActivity | Précédent / Suite / Fermer / Annuler / Enregistrer / Appliquer | Verbes courts homogènes, mutualiser ressources existantes/natives. |
| MainActivity | Choix de protection non enregistré | Choix de protection non enregistré. Réessayez. Distinguer stockage du choix et état VPN. |
| MainActivity | Reprise automatique indisponible | Reprise automatique indisponible. Ne pas suggérer une reprise garantie. |
| MainActivity | Démarrage automatique indisponible | Impossible de programmer le démarrage automatique. |
| MainActivity | Notices Rust | Notices des composants Rust (conserver textes et licences). |
| TestCenterActivity | Lancer tous les tests / Exporter le rapport | Validés, ressources uniques par action ; aucun nouvel envoi. |
| TestCenterActivity | Diagnostic : contrôles locaux… | Présentation courte + détail avant consentement sur les requêtes externes, hors tunnel et limite de preuve. |
| TestCenterActivity | Non testé / Réussi (déclaré) / Échec (déclaré) / Non applicable | Non réalisé / Réussi (déclaré) / Échec (déclaré) / Non applicable. Garder distinction manuel/automatique. |
| TestCenterActivity | Campagne interrompue, démarrage impossible | Test interrompu / Impossible de lancer les tests. Conserver l'état non comparable. |
| TestCenterActivity | Référence sélectionnée… / Conditions de comparaison | Conserver conditions identiques, provenance non confirmée pour import. |
| TestCenterActivity | Préparation et export déjà en cours | Formulations courtes et contextualisées ; pas de double campagne. |
| TestCenterActivity | Vérifiez le rapport avant de l’exporter | Conserver étape de revue et consentement à l'export. |
| TestCenterActivity | Formats TXT/JSON/CSV/ZIP | Conserver formats, intégrité, provenance et distinction des résultats automatiques. |
| SecurityDiagnosticActivity | Autorisations à examiner / Informations incomplètes | Conserver : ce n'est pas une détection d'infection. |
| SecurityDiagnosticActivity | Aucun accès ciblé accordé | Aucun accès ciblé accordé (périmètre limité aux applications visibles). |
| SecurityDiagnosticActivity | Bilan de sécurité Android / Vérifications dans Android | Présenter dans Sécurité du téléphone, conserver avertissements sur réglages et portée. |
| SecurityDiagnosticActivity | Le rapport ne contient aucun identifiant… | Conserver avertissement sur stockage/synchronisation par l'application de fichiers choisie. |
| MemoryProbe | Prêt : revenez à l’écran… | Conserver au moins 20 secondes et mesure comparative volontaire, sans maintien en éveil. |
| MemoryProbe | Mesure annulée… | Conserver raison, distinguer mesure inexistante d'un zéro. |
| EnduranceProbe | Rapport précédent disponible / Campagne en cours / Arrêt demandé | Préférer « Test » en interface, conserver codes/titres du fichier de preuve. |
| AuditCampaign | Réussis, Échecs, Non exécutés, Avertissements | Présentation UI séparée : Réussi, Échec, Non réalisé, À vérifier ; conserver numéros, statuts et avertissement de non-certification. |
| RefreshJob | Actualisation automatique non programmée / Première actualisation indisponible | Préciser filtre ou application concernée, distinguer programmation et vérification. |
| Updates | Canal officiel indisponible / Aucune version publiée accessible | Conserver exactitude pour le candidat privé, aucune promesse de mise à jour publique. |
| Updates | Mise à jour vérifiée, prête à installer | Afficher uniquement sur contrôle complet effectif. |
| DnsVpn | Notification en service / causes d'arrêt | Textes UI dédiés validés ; conserver motifs techniques dans le diagnostic et éviter publication de traces inutiles. |

Les libellés courts et textes techniques non explicitement reformulés restent disponibles dans l'inventaire ; ils ne sont pas déclarés réécrits. À l'intégration, externaliser les textes effectivement visibles dans les ressources Android (sans introduire de traduction ou localisation massive des formats de preuve). Les 43 lignes contextuelles précisent les dépendances avant application. Aucune nouvelle compilation, installation, signature ou publication effectuée dans ce tour.

## Vérification et prochaines étapes

- Relecture des 314 lignes, nombre et unicité identifiant/quantité, conservation des paramètres de formatage repérés et des 3 catégories du pluriel.
- L'intégration devra contrôler les arguments réellement passés à getString/getQuantityString, les apostrophes Android, les retours à la ligne, les états dégradés, la lisibilité à grande taille de caractères, le thème sombre/clair et les notifications réelles.
- Revoir les nouveaux libellés avec le propriétaire ou obtenir accord global sur les reformulations. Puis intégrer la totalité des décisions et des sous-écrans dans une compilation privée, sans changement moteur et avec tests de non-régression.
