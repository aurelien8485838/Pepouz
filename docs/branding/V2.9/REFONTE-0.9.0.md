# Refonte 0.9.0 — décisions explicites du propriétaire (18 décembre 2026)

Candidat CI669 signé conservé, pas de publication. Intégration consolidée après validation.
Version visible 0.9.0, conserver un versionCode Android croissant pour les mises à jour.
Logo original conservé. Style Material Design 3. Palette Céladon : #326C68, #89BBB2, #DCEDE8, #F4F9F7, #17332F.
Le bouclier bleu de démarrage original doit sourire (seule modification du tracé de la bouche).

## Accueil validé — disposition A minimaliste
- Titre : Pépouz’ vous protège
- Sous-titre : Votre protection fonctionne normalement
- Bouton : Mettre en pause
- Compteur : Blocages effectués
- Indication d’état des filtres masquée dans l’accueil (ne pas masquer les dégradations de protection).
- Navigation : Accueil / Activité / Réglages.
- Le compteur conserve sa sémantique actuelle ; les détails devront la préciser.

## États validés

| État | Titre | Sous-titre | Bouton |
|---|---|---|---|
| Actif | Pépouz’ vous protège | Votre protection fonctionne normalement | Mettre en pause |
| Limité | Protection limitée | Une partie de votre protection est indisponible | Réessayer |
| Incident | Protection indisponible | Pépouz’ rencontre un problème de fonctionnement | Réessayer |
| Pause | Pépouz’ est en pause | Votre protection est temporairement interrompue | Réactiver la protection |
| Démarrage | Activation en cours | Pépouz’ prépare votre protection | Activation en cours… |
| Indéterminé | Vérification nécessaire | L’état de votre protection n’a pas pu être confirmé | Vérifier la protection |

## Notifications validées

Glyphes monochromes unifiés en bouclier, avec coche (actif), exclamation (limité), croix (incident), pause, flèche circulaire (activation), interrogation (indéterminé), bouclier barré (arrêt).

| État | Titre | Message |
|---|---|---|
| Actif | Pépouz’ vous protège | Votre protection fonctionne normalement. |
| Limité | Protection limitée | Une partie de votre protection est indisponible. |
| Incident | Protection indisponible | Ouvrez Pépouz’ pour rétablir votre protection. |
| Pause | Pépouz’ est en pause | Votre protection est temporairement interrompue. |
| Activation | Activation en cours | Pépouz’ prépare votre protection. |
| Indéterminé | Vérification nécessaire | Ouvrez Pépouz’ pour vérifier votre protection. |
| Arrêt volontaire | Protection désactivée | Réactivez Pépouz’ pour retrouver votre protection. |
| Mise à jour | Mise à jour disponible | Une nouvelle version de Pépouz’ est disponible. |

## Activité et Réglages validés
Validation explicite du propriétaire après présentation des maquettes.
Activité : Blocages effectués (Depuis l’installation), Session en cours, Requêtes traitées, Requêtes bloquées, Requêtes en échec, Outils : Vérifier le fonctionnement / Diagnostic réseau. Périmètres cumul/session distincts, données réelles uniquement.
Réglages :
- Protection : Options de protection, Exceptions de filtrage, Sécurité du téléphone, Filtres et mises à jour.
- Personnalisation : Apparence, Notifications.
- Assistance : Aide et présentation, Signaler un bug, Suggérer une amélioration, Outils avancés.
- Informations : Confidentialité, À propos de Pépouz’.
Navigation Accueil / Activité / Réglages, sans disparition des fonctions existantes.

## Première ouverture — texte demandé par le propriétaire
- Titre : Bienvenue dans Pépouz’ !
- Slogan : Naviguez l’esprit tranquille.
- Présentation : Profitez de votre smartphone plus sereinement. Pépouz’ réduit les publicités indésirables, les traqueurs, et contribue à vous protéger des applications et sites malveillants.
- Gratuité : 100 % gratuit, sans publicité intégrée, sans collecte de vos données, sans abonnement et sans compte.
- VPN : Pour fonctionner, Pépouz’ utilise un VPN local. Android vous demandera votre autorisation.
- Limites : aucun paragraphe dans cette présentation (les conserver dans le consentement VPN et À propos).
- Bouton : Activer ma protection ! (première ouverture : déclencher le parcours normal d'autorisation VPN, jamais d'activation sans accord ; présentation consultée à nouveau : ne pas déclencher une bascule).
- Revue de précision avant intégration : le moteur filtre les connexions DNS prises en charge, ne détecte ni ne désinstalle les applications malveillantes ; l'absence de collecte par Pépouz’ doit être distinguée de la résolution DNS via des fournisseurs externes. Formulation affinée à soumettre au propriétaire.

## À propos — texte validé par le propriétaire
- Présentation : Pépouz’ réduit les publicités indésirables, limite les traqueurs et contribue à vous protéger des applications et sites malveillants. Son fonctionnement est automatique, léger et discret.
- Fonctionnalités : 100 % gratuit ; Sans publicité intégrée ; Sans collecte de vos données personnelles ; Sans abonnement ; Sans compte.
- Philosophie : Notre ambition : rendre la protection numérique accessible à tous, sans connaissances techniques ni réglages compliqués.
- Confidentialité : Votre historique de navigation n’est ni enregistré ni collecté par Pépouz’. Le filtrage s’effectue directement sur votre smartphone. Lorsque nécessaire, les requêtes DNS sont transmises à des fournisseurs DNS tiers via une connexion chiffrée.
- Limites : Pépouz’ utilise un VPN local pour filtrer vos connexions. Il ne garantit pas le blocage de toutes les publicités et de toutes les menaces, ne vous rend pas anonyme et ne remplace pas un antivirus.
- Contact : Une question ? Nous sommes à votre écoute ! pepouz.app@gmail.com
- Conserver identité, attribution et licences des tiers. Ne pas élargir les capacités : Pépouz’ filtre les connexions DNS prises en charge ; ne pas présenter le bilan de réglages comme un antivirus. Distinguer absence de collecte par Pépouz’ et traitement DNS externe.

## Vérification du fonctionnement — validée
- Titre : Vérifier le fonctionnement.
- En-tête : Vérifiez votre protection.
- Présentation : Lancez les tests pour vérifier le bon fonctionnement de Pépouz’.
- Catégories visuelles : Filtrage publicitaire, Cyberprotection, Fonctionnement du réseau, Performances ; ne pas inventer de tests ou de résultats et conserver les cas non exécutés.
- Actions : Lancer tous les tests / Exporter le rapport.
- Statuts validés : Réussi (test réalisé avec succès), À vérifier (résultat partiel ou non confirmé), Échec (anomalie détectée), Non réalisé (test non exécuté).
- Confidentialité : Les résultats restent sur votre smartphone, sauf si vous choisissez de les partager.
- Consentement aux requêtes réseau conservé ; aucune transmission automatique des rapports, aucune désactivation automatique du VPN. Test endurance 24 h reporté par décision distincte.

## Six confirmations — validées
- Pause : Mettre la protection en pause ? / Votre protection sera interrompue pendant 5 minutes, puis reprendra automatiquement si Android le permet. Internet peut être interrompu si le blocage hors VPN est activé. / Mettre en pause.
- Arrêt : Désactiver la protection ? / Votre protection restera désactivée jusqu’à votre prochaine activation. Android peut imposer le maintien du VPN. / Désactiver.
- VPN : Activer votre protection / Android vous demande l’autorisation d’utiliser un VPN local pour permettre à Pépouz’ de fonctionner. Un seul VPN peut être actif à la fois. / Continuer.
- Exclusion : Exclure cette application ? / Pépouz’ ne filtrera plus les connexions de cette application. Elle ne bénéficiera plus des deux protections. / Confirmer l’exclusion.
- Exception de sécurité : Autoriser ce site ? / Ce site et ses sous-domaines ne bénéficieront plus du filtre de sécurité de Pépouz’. Ne confirmez que si vous leur faites confiance. / Autoriser.
- Mise à jour : Installer la mise à jour ? / Une nouvelle version vérifiée de Pépouz’ est disponible. Android vous demandera de confirmer son installation. / Installer.
- Annuler doit conserver l'état courant. Sélections multiples : adapter le singulier/pluriel au nombre réel ; informer des exclusions et conserver l'indépendance du filtre publicitaire. Ne jamais annoncer une mise à jour vérifiée si elle ne l'est pas.

## Audit éditorial
Inventaire des 311 chaînes et des trois variantes du pluriel, propositions et points d’intégration : audit-editorial-ressources.json.
Inventaire lexical des littéraux Java de production : audit-editorial-litteraux-java.json.
Rapport transversal : AUDIT-EDITORIAL-0.9.0.md.
Les nouvelles propositions ne sont pas encore des décisions du propriétaire. Ne pas modifier automatiquement les clés, codes de résultat, rapports techniques ou formats de preuve.

Ne pas convertir une proposition en validation implicite.

## Orthographe des noms de fichiers — décision du propriétaire
Les exports proposés par Pépouz’ utilisent le préfixe `pépouz-`, sans e final, et l’extension portable `.pepouz.tsv` (auparavant `.pepouze.tsv`). La présentation de l’APK dans le sélecteur devient `pépouz.apk`. Le titre textuel du rapport utilise PEPOUZ TEST REPORT v2. Les marqueurs binaires de diagnostic ancien et nouveau sont tous deux refusés dans le candidat privé allégé ; les identifiants de protocole et les URL historiques restent inchangés. Le catalogue d’audit antérieur est un instantané avant cette correction.

## Seconde revue avant intégration
Les corrections éditoriales demandées le 18 décembre sont appliquées aux ressources et aux usages concernés. Voir REVUE-TEXTUELLE-AVANT-INTEGRATION.md pour les précisions de portée, les validations et les éléments dépendant du futur parcours UI. Le catalogue initial reste un historique des propositions, non une source à réappliquer automatiquement.
