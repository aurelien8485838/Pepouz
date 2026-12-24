# Pépouz’ — contrat UI/UX consolidé (19g)

## Autorité actuelle — cahier des charges maître V1.0 (validé le 6 décembre 2026)
Lire [référentiel maître](../codex/CAHIER-DES-CHARGES-V1.0.md) et [registre](../codex/CONFORMITE-V1.0.tsv), Q54–Q75/A01–A12/A16. Ces choix prévalent sur les anciennes prescriptions de quatre ou deux onglets, absence de compteur, taille agrandie par défaut, choix manuel de thème ou pause durable depuis l'accueil. Cible : un accueil avec état réel, identité officielle, compteur local cumulé de requêtes publicitaires/traqueurs (pas nombre d'impressions), action contextuelle et accès discret aux réglages ; pause cinq minutes, arrêt durable confirmé en avancé. Thème système, portrait prioritaire avec secours, texte standard et agrandissement système, composants compacts ≥48 dp. Exceptions publicitaires et sécurité séparées, avertissement et confirmation pour sécurité. Assistance et outils techniques repliés. Envoi de rapports de panne uniquement avec opt-in explicite et défaut désactivé (A06/A07). Le branding V2.8 reste inchangé. Les anciennes maquettes et décisions incompatibles ci-dessous sont historiques ; elles ne certifient pas la conformité.

## Mise en œuvre 21f41 — compteur validé
Le petit compteur de l’accueil (14 sp, thème et taille système respectés, pas de région d’annonce en direct) mesure les décisions DNS publicitaires/de suivi réussies, non les publicités retirées ou les menaces. Les tests synthétiques et réponses négatives du résolveur ne l'alimentent pas. Une seule valeur agrégée privée est conservée ; les écritures sont confirmées par lots en arrière-plan. Le dernier lot non confirmé peut être perdu lors d'un arrêt brutal. L’espace Activité avancé conserve le compteur de session technique historique et contient la définition du total de l’accueil, ainsi qu’un message si son stockage est indisponible. Aucun nouveau contrôle ni ressource graphique. Le rendu Android et l'accessibilité physique restent à qualifier. Voir [AUDIT-21F41.md](../codex/AUDIT-21F41.md).

## Historique — 21f39, mandat PO précédent (remplacé par V1.0)
Accueil minimal : identité officielle, état réel lisible, deux indications courtes de couverture, action principale et avertissements uniquement nécessaires. Deux destinations principales Accueil/Réglages ; détails Protection/Activité accessibles depuis l'espace avancé replié. Les anciennes prescriptions de quatre onglets, compteurs ou raccourcis sur l'accueil sont remplacées. Aucun nouveau choix graphique officiel : ressources verrouillées conservées. Pas d'état souriant/positif de couverture complète sans tunnel prêt et deux filtres confirmés actifs. Pas de promesse de blocage total. Automatisation par défaut, respect du consentement et de la pause volontaire. Recette Android et accessibilité encore obligatoires.

Référence 1.9.6/35, 5 décembre 2026. Spécification de développement, non preuve de conformité ni de disponibilité fonctionnelle.

## Autorité et traçabilité

`DECISIONS.tsv` contient 300 entrées individuelles récupérées des ateliers 2–7, avec identifiants stables, catégorie, libellé et décision A. Parmi elles : 260 validées (dont UX-4-02 modifiée par le PO), 40 proposées (atelier 7). Les 36 décisions de l'atelier 1 ont été approuvées globalement par le PO, mais la liste exacte demeure non récupérée malgré une nouvelle recherche ; elles ne sont pas inventées ni numérotées artificiellement. Total déclaré : 296 approuvées, 40 proposées, 336 après une éventuelle validation intégrale. Un « Continue » ne valide pas les options graphiques encore ouvertes. Les exigences d'accessibilité déjà approuvées aux ateliers 2, 3 et 6 restent obligatoires.

Ordre de priorité : contraintes AGENTS.md et sécurité/confidentialité ; décisions explicites récentes du PO ; identité V2.8 officielle et décisions antérieures ; propositions à confirmer. Les illustrations de conversation sont des prototypes, pas des ressources du produit. En cas de conflit, signaler plutôt que choisir arbitrairement.

## Addendum impératif — Branding V2.8 (lot 19-BR1)

Le mandat explicite du PO du 5 décembre 2026 remplace les anciennes prescriptions de marque et expressions. Le nom commercial exact est **Pépouz’** (apostrophe ASCII, accent aigu), slogan « Naviguez l’esprit tranquille. ». Les logotypes clair/sombre et les six emblèmes V2.3 du pack V2.8 sont les seules ressources artistiques de référence. Les anciens logos et palettes V2 sont historiques, non applicables aux nouveaux écrans. Les décisions structurelles, dimensions, interactions, exigences de confidentialité et de sécurité ne changent pas. Voir [référentiel actif](../branding/V2.8/INTEGRATION.md) et [audit BR1](../codex/BRANDING-AUDIT-19-BR1.md).

Correspondance visuelle explicite du pack : ACTIVE turquoise souriant ; DEGRADED/DNS_OUTAGE/DNS_OUTAGE_UDP_ONLY orange attentif ; INCIDENT rouge préoccupé ; PAUSED gris au repos ; STARTING/RECONNECTING/TRANSITION bleu neutre. UNKNOWN gris interrogatif est une ressource réservée, sans nouvel état du moteur. Les anciennes catégories d'erreur DNS en rouge sont remplacées **visuellement uniquement** : messages précis, prédicat warning(), résolution du moteur et actions inchangés. La pause grise est maintenant explicitement validée. Les 40 décisions restantes de l'atelier 7 ne le sont pas.

Le registre `DECISIONS.tsv` conserve les réponses historiques sans les réécrire. Pour UX-4-02, UX-6-04, UX-6-05 et UX-6-06, la description graphique officielle V2.8 ci-dessus prime (turquoise actif, attentif orange, préoccupé rouge, neutre bleu). Le reste des décisions, notamment les durées, demeure applicable.

## Addendum impératif — rédaction accessible (lot 19-BR2)

Le PO exige désormais des textes **simples, brefs et clairs, adaptés à un utilisateur néophyte**. Ce mandat précise l’atelier 5 : vouvoiement, libellé court orienté action, phrase courte et concrète, pas d’anglicisme ni de sigle non indispensable. Les titres décrivent la situation réelle ; les détails donnent la conséquence, la conduite à tenir, puis la précision technique utile. Le DNS est expliqué dans À savoir ; les détails UDP/TCP, le consentement réseau, les limites, le périmètre des vérifications et les conséquences de l’export ne sont pas supprimés. Les rapports destinés à l’audit conservent leurs champs, identifiants, schémas et mesures ; leur titre humain utilise le nom commercial officiel. Les noms techniques ASCII, clés, IDs de canaux et contrats de mise à jour restent inchangés. La simplification des textes visibles n'est pas une validation des choix atelier 7 restés proposés. Voir [audit BR2](../codex/BRANDING-AUDIT-19-BR2.md).

## Identité graphique et composants

Source active : `docs/branding/V2.8/tokens.json`, `docs/branding/V2.8/INTEGRATION.md`, ressources `values/pepouz_colors.xml` et `values-night/pepouz_colors.xml`. Palette V2.8 : bleu nuit #0B2545, turquoise signature #14B8A6 ; actions #087F75 en clair et #5EEAD4 en sombre ; fond #F5F9FA en clair et #081525 en sombre. Police système Android sans-serif. Logo, six pictogrammes et icônes de lancement verrouillés, sans redessin. Les valeurs 52 dp de hauteur minimale des boutons, 16 dp de rayon de carte et d'espacement interne sont explicitement approuvées et priment sur les anciennes valeurs de composants ; 48 dp reste le minimum tactile général. L'arrondi modéré des boutons est interprété pour la première intégration par le rayon moyen existant de 16 dp, sans créer de nouveau token de couleur. Aucun plafonnement de hauteur ou de lignes pour les boutons agrandis. Les textes en sp, tailles et marges historiques non contredites sont conservés.

Material Symbols Rounded et Switch Material 3 constituent des cibles visuelles, pas une autorisation d'ajouter une dépendance ; évaluer une réalisation native avec ressources vectorielles légères et licences vérifiées, sans modifier la chaîne Maven ni la taille d'APK sans mesure. Les graphes, panneaux et contrôles doivent être fonctionnels et accessibles ; aucune commande de démonstration dans l'APK. Ne pas imposer un remplacement global des composants natifs. Les bordures de carte et le reste du design system feront l'objet du lot 8e ; contrôler contraste et densité en clair/sombre avant de généraliser.

## Logo expressif et états

Ne pas redessiner le logo de marque ni l'icône du lanceur. Utiliser uniquement `pepouz_active.xml`, `pepouz_warning.xml`, `pepouz_error.xml`, `pepouz_disabled.xml`, `pepouz_initializing.xml` et `pepouz_unknown.xml` pour les états graphiques, conformément à la correspondance officielle. Les ressources d'expression historiques ont été archivées hors du répertoire Android `res`. Pas de clignotement, d'animation stable permanente ni de score arbitraire. Durées cibles 240 ms pour le logo, 220 ms standard ; respecter réglages Android et arrêt hors écran.

| HomeUiState | Présentation cible | Justification et garde |
|---|---|---|
| ACTIVE | Turquoise, souriant | État READY du moteur ; ne signifie ni absence de menaces ni disponibilité Internet vérifiée indépendamment |
| DEGRADED | Orange, attentif | Repli UDP visible et limites TCP explicites |
| DNS_OUTAGE | Orange, attentif | Signal d'indisponibilité DNS du moteur, sans diagnostic inventé |
| DNS_OUTAGE_UDP_ONLY | Orange, attentif | Indisponibilité DNS et repli UDP simultanés : les deux informations doivent subsister |
| INCIDENT | Rouge, préoccupé | État d'incident, cause exacte seulement si connue |
| PAUSED | Gris, au repos | Arrêt volontaire distinct d'un incident ; pas de sourire |
| STARTING | Bleu, neutre | Démarrage non terminé |
| RECONNECTING | Bleu, neutre | Reconnexion en cours ; ne pas assimiler à ACTIVE |
| TRANSITION | Bleu, neutre | État transitoire, pas de protection confirmée |
| Réserve graphique uniquement | Gris, interrogatif | Aucun état moteur artificiel ajouté pour utiliser Indéterminé |

Source de l'état : `HomeUiState.resolve` et signaux existants de `DnsVpn`, `TcpHealth`, sans modifier le modèle de décision pour un objectif visuel. Garder `Rules.current().homeProtectionText(...)` séparé du statut VPN ; un tunnel actif ne prouve pas une cyberprotection DNS opérationnelle. Qualification/activation du module sécurité DNS reste ouverte. Libellé textuel exact, détails contextualisés et annonce accessible sans double lecture du logo. Les libellés génériques validés ne doivent pas faire disparaître un état détaillé (p. ex. repli UDP et panne DNS simultanés).

## Architecture et raccordement aux fonctions réelles

Cible : Accueil, Protection, Activité, Réglages, libellés toujours visibles, barre inférieure permanente sur écrans principaux, navigation retour native ; détails contextuels au besoin, préserver contexte et gardes de cycle de vie. Pas de nouvelle activité exportée ni nouvelle permission par simple refonte. Inventorier et conserver chaque action existante avant migration.

| Espace cible | Entrées existantes à conserver | Contrat ou limite |
|---|---|---|
| Accueil | `MainActivity`: `status`, `statusDetail`, `toggle`, `securityStatus`, `exceptionStatus`, `count`, `sessionScope`, `install` | État en haut, action adaptée, jusqu'à quatre raccourcis réels en deux colonnes, annonce sur changement, mise à jour disponible visible. Ne pas afficher un historique fictif |
| Protection | `MainActivity`: `exceptions`, `appExceptions`, activation/arrêt VPN, `Rules`, `SecurityDiagnosticActivity.deviceSecurity` | Garde de consentement VPN ; confirmation d'arrêt et explication contextuelle ; exceptions non appliquées visibles, règles prioritaires, diagnostic limité aux API et applications visibles |
| Activité | `MainActivity.diagnostic`, compteurs `DnsVpn.diagnostics`, `TestCenterActivity` | Compteur session courante/dernière conservé, pas de journal de domaines/adresses ; ne pas inventer des séries journalières ou un bouton d'effacement d'historique inexistant. Si source d'événements agrégés inexistante, présenter limite ou reporter la fonctionnalité, sans collecte implicite |
| Tests et audits | `TestCenterActivity`, `SelfTest`, `CyberSelfTest`, `AuditCampaign`, `MemoryAudit`, `EnduranceLog`, `AuditComparison` | Préserver 52 entrées historiques et rapport cyber séparé 16 scénarios ; progression réelle et annulation ; tests réseau avec consentement ; import non authentifié et métadonnées déclarées distincts ; gardes concurrence et cycle de vie |
| Rapports | `AuditExport`, `ReportIo`, `AuditCampaignFile`, `TestCenterActivity`, export sécurité | Préserver TXT/JSON/CSV/ZIP existants, bornes, aperçu et consentement, sélecteur Android, traitement hors UI ; pas de données sensibles dans les rapports ordinaires et notifications ; ne pas promettre l'atomicité d'un fournisseur externe |
| Réglages | `RefreshJob.manual`, `Updates`, `Settings.ACTION_VPN_SETTINGS`, `Settings.ACTION_APP_NOTIFICATION_SETTINGS`, informations et limites | Maintenir contrôles de provenance, anti-downgrade et disponibilité de mise à jour ; aucune préférence factice, aucune réinitialisation globale avant inventaire des effets et accord ; clair/sombre/système à implémenter sans changer les réglages Android globaux |
| Transversal | `Notifications`, `BrandUi`, `SecurityDiagnosticActivity`, dialogues et sélecteurs existants | Préserver les IDs de requêtes/notifications et la confidentialité ; explication avant permissions ; messages réels, états d'erreur, absence et inapplicabilité distincts |

Les maquettes historiques contenant chiffres et fonctions hypothétiques (compte, synchronisation, score antivirus, historique de navigation, etc.) n'autorisent aucune nouvelle collecte ou fonction. Priorité au socle existant. Les fonctionnalités non présentes sont des écarts à instruire, pas des éléments à simuler.

## Textes, diagnostic et accessibilité

Glossaire : `DECISIONS.tsv` atelier 5. Centraliser progressivement dans `strings.xml`, pluriels et formatage localisé ; conserver identifiants et formats de rapport techniques. Un blocage n'est pas une menace neutralisée ; un contrôle synthétique réussi n'est pas une preuve de passage TUN. Éviter faux positif d'alerte, score de sécurité, promesse totale, code d'erreur sans explication. Séparer zéro, inconnu, non applicable, non exécuté et indisponible. Notifications sans détails sensibles.

Cibles de recette (pas de certificat) : 48 dp minimum, 52 dp minimum des boutons partagés, contrastes texte courant >=4,5:1 et grand >=3:1 ; information jamais uniquement colorée ; texte agrandi et retour à la ligne, TalkBack et focus, préférences animation/vibration, paysage et tablette, commandes sans geste exclusif. Les 40 choix de l'atelier 7 restent proposés, même lorsque certains répètent une obligation antérieure. Le test physique à 200 % est un objectif sur versions compatibles, pas un résultat établi.

## Jalons et critères de sortie

| Atelier / lot | Périmètre | Critère de sortie |
|---|---|---|
| 8a / 19a | Inventaire | Audit ciblé livré ; pas de validation globale |
| 8b / 19b | Registre et contrat | 300 entrées traçables, 36 manquantes déclarées, cibles et limites raccordées, contrôle statique |
| 8c / 19c | Fondations | Dimensions approuvées, tokens clair/sombre cohérents, ressources et contrastes contrôlés, aucune régression ; première passe dimensions distincte de clôture complète |
| 8d / 19d | Logo expressif | Ressources officielles dérivées, les neuf états exacts, test de mapping et contrastes, recette Android |
| 8e / 19e | Composants | Boutons, cartes, états, focus, bordures et commandes réutilisables ; tests visuels et statiques |
| 8f / 19f | Navigation | Quatre onglets, restauration et retour, toutes actions existantes accessibles, aucun écran sans issue |
| 8g–8k | Accueil, Protection, Activité, Réglages, transversal | Inventaire actions avant/après, aucune fonction factice, tests gardes et erreurs, preuves de rendu |
| 8l–8n | Textes, animations, accessibilité | Ressources et statuts exacts, pas de travail permanent, tests de lecture et taille sur Android |
| 8o | Intégration | JVM, Python, Android/Rust/JNI, Lint, CI du SHA exact et protocole physique, bilan des écarts |
| 9 / 20 | Audit final | Régressions, performances A-006/A-007/A-019 et sécurité, preuves indépendantes A-008/A-014 |
| 10 / 21 | Consolidation et recette | Signature, distribution, décision humaine explicite ; publication verrouillée jusque-là |

Recette physique à conserver séparée : petits/grands écrans, clair/sombre, police agrandie, TalkBack, rotation/paysage, retour/onglets, permissions et VPN, démarrage/arrêt/reconnexion, états dégradés, reprise réseau, exports/annulations, comparaisons mémoire, CPU, batterie et latence DNS. Les tests statiques contrôlent le source mais ne certifient pas le rendu. Aucune clôture de la recette physique sur seule CI verte.

## Mise en œuvre 19c2 / 19d1
Les trois variantes statiques orange neutre, rouge sérieuse, bleue neutre sont raccordées à l’accueil par `HomeUiState.tone()` et `MainActivity.render()`. Les couleurs spécifiques aux états sont dans `values*/pepouz_status_colors.xml`, séparées de la palette officielle. Tracés d’origine, sourire et pause historiques préservés. Voir [audit de mise en œuvre](../codex/UI-UX-AUDIT-19C2-19D1.md) pour les valeurs exactes, critères et preuves. Le gris de pause reste proposé ; aucun changement d’état moteur, aucune animation ajoutée et aucune recette de rendu Android attestée.

## Mise en œuvre 19e
`BrandUi.Card` porte le rayon/padding 16 dp, l'espacement 8 dp et le contour décoratif 1 dp (40 % du token outline, choix de mise en œuvre). Carte d'état, sécurité, statistiques et corps des sections repliables utilisent le composant commun. Le texte courant et la conversion dp sont partagés ; les rôles PRIMARY, SECONDARY, DESTRUCTIVE sont disponibles, le dernier appliqué à l'effacement du rapport d'endurance sans changer la confirmation. Pas de nouveaux glyphes ni composant tertiaire sans usage réel. [Audit 19e](../codex/UI-UX-AUDIT-19E.md). Recette visuelle/physique ouverte.

## Mise en œuvre 19f
Quatre onglets natifs dans MainActivity, barre inférieure distincte du contenu défilant ; état sélectionné natif, libellés et icônes, quatre ScrollView stables, restauration du nom et retour Accueil. Les fonctions historiques sont réparties selon leur usage et les compteurs miroirs conservent leur portée de tunnel. Gardes asynchrones invalidées au changement d'onglet, aucun nouveau polling. Centre d'audit secondaire conservé. Pas d'historique ou de statistiques artificielles. [Audit 19f](../codex/UI-UX-AUDIT-19F.md). Les tailles exactes de la navigation, le retour gestuel et le rendu adaptatif restent à vérifier sur Android ; aucune transition animée ajoutée.

## Mise en œuvre 19-BR2b / début BR3
Appliquer le mandat Pépouz’ V2.8 et le style simple, bref et clair : libellés grand public séparés des rapports techniques ; une liste de sécurité vérifiée ne suffit pas à annoncer une protection active. Le glyphe de navigation Accueil suit les couleurs du thème et les autres tracés 1,8 dp. Petite icône de notification neutre, état explicité par le texte ; aucun redessin des six expressions. Voir [audit](../codex/BRANDING-AUDIT-19-BR2B.md).

## Mise en œuvre 19-BR3a
Démarrage natif adapté à l’API sans délai ni statut fictif ; le logo de marque est statique, distinct de l’état du moteur. Glyphes fonctionnels 24 dp et trait 1,8 dp arrondis, bouclier sans coche, exceptions associées à Filtrage. Six expressions et assets verrouillés inchangés. [Audit](../codex/BRANDING-AUDIT-19-BR3A.md).


## Mise en œuvre 19-BR3b
Dialogues natifs : surface du thème V2.8, texte courant et secondaire officiels, actions textuelles de 48 dp minimum, sans capitales forcées, états désactivés atténués ; confirmation destructive distincte uniquement pour remplacer/effacer le rapport d’endurance. Les boutons principaux hors dialogue restent à 52 dp. Le contenu, les limites, le retour, le focus, les listes et le clavier continuent à utiliser les mécanismes natifs ; rendu et empilement sur petit écran à vérifier. [Audit BR3b](../codex/BRANDING-AUDIT-19-BR3B.md).

## Mise en œuvre 19g / 8g — accueil
La carte d’état officielle reste en tête après le logotype et le slogan. Les exceptions non appliquées sont signalées avant les accès rapides ; l’installation de mise à jour reste visible si le fichier existe. Quatre boutons natifs (sécurité du téléphone, sites à autoriser, diagnostic réseau, tests et audits) conduisent aux actions existantes après sélection de Protection ou Activité. La grille s’adapte à une colonne pour largeur <360 dp ou fontScale >=1,3 (choix d’implémentation), sans hauteur de texte fixe ; minimum 80 dp, espacement 8 dp, glyphe 24 dp. Nouveau glyphe fonctionnel de liste de tests, non emblème d’état, même trait 1,8 dp et token que les glyphes existants. Aucun asset verrouillé modifié. Synthèse cyberprotection distincte et compteur réel de session sous la grille, sans historique ; absence de session initiale vs zéro réel à approfondir au lot Activité. Les actions communes (activation/arrêt et autorisations) seront finalisées en 8h. Pas d’animation ajoutée. Recette Android ouverte. [Audit 19g](../codex/UI-UX-AUDIT-19G.md).

## Mise en œuvre 19h / 8h
Cartes cyberprotection, bilan Android, exclusions ; avertissement avant modules ; limites et paramètres VPN repliables. Confirmation de pause commune aux deux cartes, nouvelle vérification au clic ; explication avant consentement natif si nécessaire. Éditeur historique préservé. [Audit 19h](../codex/UI-UX-AUDIT-19H.md).

## Mise en œuvre 19i–19j / 8i–8j
Activité : zéro réel distinct d’une absence de tunnel dans le processus ; diagnostic passif, synthèse et détails repliables, sans historique supplémentaire. Réglages : cartes mises à jour, notifications Android, confidentialité, À propos ; limites repliables et état de dépliage restauré. Version réelle, slogan officiel, textes courts. Échec d’ouverture des réglages système géré. Aucun sélecteur de thème ou reset factice ; choix du thème à implémenter en 19j2. [Audit](../codex/UI-UX-AUDIT-19I-19J.md).

19j2 : Apparence, sélection exclusive Comme le téléphone / Clair / Sombre, Annuler ou Appliquer ; défaut système. Préférence privée séparée, surcharge nocturne des activités et restauration de l’onglet. Démarrage système et rendu physique à contrôler ; réinitialisation globale non implémentée. [Audit 19j2](../codex/UI-UX-AUDIT-19J2.md).


19k1 : état vide et démarrage explicites ; sept phases réelles, annulation visible ; raison de désactivation des exports selon les gardes locales, sans changer les contrôles d’accès. [Audit](../codex/UI-UX-AUDIT-19K1.md).

19k2 : distinguer liste vide, résultat partiel et absence de résultat ; expliquer les erreurs d’export sans masquer les limites. Libérer le verrou avant livraison du résultat. Notification de mise à jour développable. [Audit](../codex/UI-UX-AUDIT-19K2.md).

### 19m — Transitions natives ciblées
Le nouveau pictogramme remplace immédiatement l’ancien, puis son opacité passe de 90 % à 100 % en 240 ms nominales. Navigation : déplacement entrant de 4 dp sur 220 ms nominales, sans atténuation des textes. Animations finies, uniquement si visibles et attachées, autorisées par Android et hors économie d’énergie au démarrage ; annulation avant masquage ou pause. Aucun changement des vecteurs officiels ou de l’état fonctionnel. Pas de fondu entre deux expressions contradictoires. Recette Android et micro-interactions restantes ouvertes. [Audit](../codex/UI-UX-AUDIT-19M.md).

### 19n — Accessibilité ciblée
La navigation passe à deux rangées si hauteur >=480 dp et (largeur <320 dp ou largeur <480 dp avec fontScale >=1,3), sans changer l'ordre des quatre destinations ; seuils techniques à valider. Titres natifs de panneau et des cartes d’état à partir de l’API 28, avertissements en région d’annonce polie, compteurs non marqués comme titres. Contraste contrôlé sur les tokens (pas le rendu). Les pictogrammes verrouillés restent inchangés. Le lot ne vaut ni validation des 40 décisions proposées de l’atelier 7 ni conformité globale. [Audit 19n](../codex/UI-UX-AUDIT-19N.md).

## Mise en œuvre 19o1 — intégration ciblée
Les volets VPN et À savoir conservent leur ouverture dans le Bundle, sans préférence durable. Le bouton de diagnostic explique la préparation et retrouve son état sans livraison obsolète. La vérification APK échoue de façon bloquante en cas d’erreur de plateforme ; les boutons retrouvent leur disponibilité et l’autorisation d’installation revalide le cycle de vie. Le compteur est explicitement propre à chaque session. [Audit 19o1](../codex/UI-UX-AUDIT-19O1.md). 8o reste ouvert : éditeur individuel des exceptions et recette Android.


### 19o2 — Sites à autoriser
Liste native avec ajout individuel, suppression confirmée, état vide, validation explicite et brouillon local non persisté. Validation et limites historiques conservées, doublons nouveaux refusés, ancien éditeur réservé aux listes hors limites. Aucun changement de la logique de filtrage. Hauteur de liste 200 dp et lignes 48 dp minimum ; contrôle sur appareil indispensable pour clavier, grandes polices, défilement, TalkBack et rotation. [Audit](../codex/UI-UX-AUDIT-19O2.md).

### 20e1 — Recherche des sites autorisés
Recherche locale par sous-chaîne sans distinction de casse ; affichage filtré uniquement, retrait confirmé selon indice réel du brouillon, message spécifique sans résultat. Effacement de la recherche après ajout ; aucune nouvelle persistance. Les limites et le chemin d'application historique restent inchangés. Recette Android ouverte.
