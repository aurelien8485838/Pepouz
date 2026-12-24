> **Avenant PO V1.1 prioritaire (7 décembre 2026)** : lire `docs/codex/REFERENTIEL-V1.1/` (cahier des charges, mandat, feuille de route et matrices). Les portes antérieures sont historiques ; les exigences finales restent inchangées hors arbitrage simplicité antérieur.

> **Arbitrage ultérieur prioritaire :** [simplification du 7 décembre 2026](ARBITRAGE-PO-2026-12-07-SIMPLICITE.md). Les obligations de rapports de panne distants ci-dessous sont historiques ; les tests embarqués sont réservés aux versions de développement.

# Pépouz’ — Cahier des charges maître V1.0

**Statut : VALIDÉ PAR LE PROPRIÉTAIRE DU PROJET, 6 décembre 2026.**

Base technique au moment de la validation : copie expérimentale 21f39, version Android 1.9.6 / 35. Ce document fixe la cible, pas le niveau de conformité actuel. Le registre [CONFORMITE-V1.0.tsv](CONFORMITE-V1.0.tsv) contient les 94 décisions initiales (Q01–Q94) et les 18 arbitrages définitifs (A01–A18), soit 112 entrées. Tous les arbitrages complémentaires ont été explicitement validés ; ils prévalent sur une formulation antérieure incompatible. Les choix historiques UI/UX et les ressources officielles V2.8 restent applicables uniquement s'ils sont compatibles avec ce mandat. Aucun changement de périmètre ni publication sans accord explicite du PO.

## Extension validée : moteur hybride (21f42)

Le PO a approuvé le 6 décembre 2026 une architecture hybride, multicouche, évolutive et autonome. Voir [EXTENSION-MOTEUR-HYBRIDE.md](EXTENSION-MOTEUR-HYBRIDE.md) pour les cinq couches, les preuves et garde-fous. Les 112 décisions V1.0 ne sont pas annulées : blocage réseau uniquement, aucun jargon ou contrôle supplémentaire, aucune promesse de protection absolue. La sélection des fournisseurs et l'activation d'heuristiques restent soumises à qualification.

## 1. Identité, philosophie et produit (Q01–Q06)

Pépouz’ est une protection Android quotidienne, automatique, discrète, entièrement gratuite et sans monétisation, publicité interne, abonnement, compte ou inscription. Public prioritaire : néophytes et personnes âgées, accessible à tous. Protection et maintenance seulement, aucune fonctionnalité annexe. Branding officiel V2.8 inchangé (accent aigu et apostrophe turquoise signature ; conserver les ressources verrouillées et les identifiants techniques). **Installer, autoriser une fois, oublier. Toute complexité non indispensable doit rester dans le moteur.** L'application ne garantit pas la suppression de toutes les publicités ni une sécurité absolue.

## 2. Filtrage publicitaire (Q07–Q13)

Blocage dans toutes les applications et tous les navigateurs compatibles, pour les requêtes DNS effectivement prises en charge. Publicités, traqueurs, domaines publicitaires intrusifs. Équilibre efficacité/compatibilité, sources reconnues, auditées et sélectionnées automatiquement parmi les configurations approuvées. Ne pas intercepter HTTPS, ni installer de certificat racine ; accepter les publicités intégrées au contenu lorsque techniquement indissociables. Exceptions locales simples en cas de dysfonctionnement. Les exceptions publicitaires ne doivent jamais être héritées par la cyberprotection. Une exception de sécurité ne doit pas non plus annuler une règle publicitaire indépendante. Le blocage sécurité prime en cas de chevauchement actif.

## 3. Anti-malware réseau (Q14–Q21, A17)

Cyberprotection réseau préventive : domaines connus liés aux malwares, phishing, escroqueries, commande de botnets et autres menaces qualifiées. Automatique dans les applications et navigateurs lorsque détectable. Indicateurs fiables, règles conservatrices, pas de heuristique arbitraire. Sources reconnues, complémentaires, qualifiées et légalement redistribuables. Blocage silencieux ; alerter uniquement si intervention utile ou incident important. Diagnostic local facultatif en avancé. Ne jamais analyser les SMS, fichiers personnels ou messages ; pas de moteur antivirus APK ou de promesse de désinfection. Expliquer les limites de la protection DNS sans surcharger l'accueil.

## 4. Architecture (Q22–Q29)

Java Android natif et Rust/JNI existants, sans réécriture inutile. VPN DNS local sans root, filtrage local sans serveur VPN de transit de navigation. Résolveurs DNS chiffrés de confiance, secours chiffrés approuvés ; IPv4/IPv6, UDP/TCP, Wi-Fi/réseaux mobiles. Détecter/limiter les contournements compatibles sans casser les applications. Pas de MITM HTTPS ni d'installation de certificat racine. Détecter un conflit de VPN et expliquer simplement qu'Android n'en accepte qu'un actif à la fois pour le profil. Ne jamais ajouter un contournement non filtré implicite. Ne pas assimiler DNS chiffré à anonymat : des requêtes autorisées sont transmises à des résolveurs tiers.

## 5. Autonomie (Q30–Q37, A08–A10)

Installation, explication courte, consentement VPN initial, deux protections actives par défaut. Démarrage automatique du **service** avec Android si autorisé, pas d'ouverture intempestive de l'activité. Recommander le VPN permanent Android sans imposer le blocage d'Internet hors VPN. Pause de 5 minutes par défaut, reprise automatique dans les limites du système ; arrêt durable accessible uniquement en avancé avec confirmation, respecté après redémarrage. Reconnexion réseau et récupération après arrêt système automatiques lorsque possibles. Aide batterie constructeur uniquement en cas de restriction problématique. Sans Internet, conserver les protections locales valides ; reprendre au retour de la connexion. Respecter retrait de consentement et arrêt forcé Android ; ne pas promettre un redémarrage dans des conditions interdites par le système.

## 6. Mises à jour (Q38–Q46, A13–A15)

Vérifier les listes publicitaires et de sécurité environ toutes les six heures, téléchargement si changement ; reprise avant expiration. Cadence indicative, non horaire garanti. Wi-Fi et réseau mobile avec économie de données. Les deux familles de listes sont qualifiées et signées ; authentification indépendante avant toute installation, rejet des données corrompues, non autorisées, expirées et obsolètes. Installation atomique en arrière-plan sans arrêt volontaire du filtre. En cas d'échec, conserver le dernier état valide tant qu'il l'est et réessayer automatiquement. Une liste sécurité expirée ne doit plus être comptée comme une protection fiable ; maintenir les autres protections et tenter une récupération. Hébergement HTTPS statique fiable, économique, sans clé privée sur serveur, sans monétisation. Source, hébergement, clés et cadence opérationnelle doivent être qualifiés avant exploitation. Pas d'URL ou de clé de confiance fictive.

Mises à jour APK : détection et téléchargement automatiques depuis le canal officiel direct, vérification de l'intégrité, de l'identité, de la signature et de l'anti-retour, installation avec confirmation Android lorsque requise. Ne jamais contourner le consentement ou les autorisations d'installation. Le choix technique de télécharger l'APK sur réseau non facturé peut être conservé pour économiser les données tant qu'il n'empêche pas une intervention utile ; à confirmer en recette. Aucun mécanisme de mise à jour ne doit publier lui-même une release.

## 7. Sécurité et résilience (Q47–Q53, A11–A12)

Récupération automatique et maintien de l'accès Internet lorsque possible, signalement honnête de l'état dégradé. Essayer les résolveurs DNS chiffrés de secours, puis signaler une dégradation si aucun repli approuvé ne fonctionne ; aucun repli DNS clair silencieux. Contrôles préventifs des faux positifs, exceptions ciblées, autocontrôles légers intégrés. Reconstruire les index en arrière-plan, publier atomiquement, maintenir les générations du cache cohérentes. Exceptions de sécurité exclusivement dans l'espace avancé, avertissement sur l'exposition à une menace et confirmation explicite ; ne pas copier automatiquement les exceptions publicitaires. Révocation et récupération des clés compromises via chaîne de confiance indépendante. Dépendances verrouillées, audit de vulnérabilités, contrôles d'intégrité et licences ; pas de nouvelles permissions ou dépendances sans justification et accord. Ne jamais contourner les garde-fous de publication.

## 8. Interface et navigation (Q54–Q61, A04–A05, A09, A16)

Un accueil et un accès Réglages discret, pas de barre à quatre onglets ni de tableau de bord. Accueil : logotype et emblème expressif officiels, état principal, petit compteur cumulé de publicités/traqueurs bloqués, unique action contextuelle utile (activer/reprendre/pause), avertissement nécessaire seulement. Message en état complet : « Vous êtes protégé ». Cet état exige les deux filtres confirmés et le tunnel prêt, et n'est pas une garantie de protection totale. Une exception d'application qui contourne le VPN doit rester explicitement décrite. Ne pas assimiler configuration ou liste chargée à protection effective.

Le compteur doit représenter des **requêtes DNS publicitaires et de traqueurs effectivement bloquées** et non des impressions publicitaires mesurées ou des blocages de menaces ; la définition exacte est accessible et les totaux agrégés sont conservés localement entre redémarrages. Aucun historique de navigation. Ne pas réutiliser les anciens totaux de session toutes catégories pour ce compteur. Les blocages doublement classés seront attribués une seule fois à la sécurité dans le moteur (choix technique conservateur pour éviter de gonfler le compteur publicitaire ; recette requise). Les statistiques détaillées restent en avancé.

Réglages : exceptions publicitaires locales simples, à propos, rubrique « Assistance et outils techniques » repliée par défaut. Commandes indépendantes des deux protections (actives par défaut), exceptions de sécurité, arrêt durable confirmé, actualisation manuelle, diagnostics, centre de tests, exports et informations techniques regroupés dans cette rubrique. Ne solliciter l'utilisateur qu'en cas de réelle nécessité, avec phrase courte et action adaptée. Préserver les outils existants sans les exposer inutilement.

## 9. Design et accessibilité (Q62–Q69, A01–A03)

Thème Android automatique, palettes et logos officiels V2.8 préservés. Texte de taille standard Android, agrandissement système respecté intégralement, aucun plafonnement arbitraire. Composants visuellement compacts, zones tactiles d'au moins 48 dp (52 dp existants compatibles). Pictogrammes expressifs officiels, animations discrètes ponctuelles, respect réduction système. Français courant, vouvoiement, textes courts, aucun jargon apparent. TalkBack, contrastes élevés, état communiqué par texte et couleur. Portrait prioritaire sur smartphone, adaptation de secours si Android impose autre orientation ; ne pas casser les grands écrans. Les prototypes de conversation sont indicatifs et ne remplacent pas les assets officiels.

## 10. Notifications (Q70–Q75)

Notification permanente VPN minimale lorsque requise ou utile. Pas de notification pour les blocages ordinaires ni pour les actualisations réussies. Alerter uniquement si interruption persiste ou intervention nécessaire. Pas de son/vibration propre par défaut. Toujours représenter l'état réel du tunnel et des deux protections, jamais un faux sentiment de sécurité. Les restrictions Android et les préférences système peuvent affecter la visibilité des notifications.

## 11. Confidentialité et compatibilité (Q76–Q84, A06–A07)

Pas de compte, suivi publicitaire, télémétrie générale ni historique de domaines, URL ou adresses personnelles ; permissions strict minimum. Rapports locaux minimisés et export volontaire conservés. **Seule exception autorisée à l'absence de transmission automatique : rapports de panne minimisés, après consentement facultatif explicite, désactivés par défaut.** Le refus ne dégrade pas la protection. Les rapports distants sont conservés 30 jours maximum sauf incident justifiant une conservation encadrée ; aucun envoi tant que schéma, consentement, retrait, endpoint, sécurité et politique de conservation ne sont pas qualifiés. Minimiser les données et métadonnées (aucun domaine visité, URL personnelle, historique, secret ou identifiant publicitaire). Le résolveur et l'hébergeur peuvent voir des métadonnées réseau ; politique de confidentialité transparente. L'export technique volontaire ne vaut pas consentement à la transmission automatique.

Android 8.0 (API 26) et versions suivantes après qualification, ARM 32/64 bits et x86 32/64 bits, sans services Google obligatoires, tester notamment Samsung, Xiaomi/Redmi, Pixel, Motorola, Oppo/Realme et appareils représentatifs anciens/entrée de gamme. Français à la première version, architecture traduisible. Ne pas garantir une compatibilité non démontrée.

## 12. Performance, maintenance et distribution (Q85–Q94, A18)

Cibles à mesurer sur téléphone dans un protocole comparatif reproductible : APK universel <5 Mio sauf nécessité démontrée ; PSS repos <50 Mio, activité <80 Mio ; surconsommation batterie <2 points sur 24 h ; surcoût médian DNS <50 ms et latences extrêmes mesurées ; CPU minimal. Tout dépassement justifié est soumis à validation ; aucune vérification de sécurité sacrifiée. Conserver la batterie complète de tests automatiques locaux accessible en avancé, sans tests lourds permanents. Rapports TXT, JSON, CSV et ZIP utiles à la maintenance.

APK signé via canal officiel direct, sans Google Play obligatoire, CI complète, audit sécurité, recette physique multi-appareils et corrections obligatoires. Publication uniquement après accord explicite du propriétaire du projet, indépendamment du statut CI. Stabilité, sécurité et efficacité avant toute nouveauté.

## Autorité des arbitrages et preuves

Le registre TSV associe chaque décision à une première observation du code 21f39 et, le cas échéant, au delta 21f40. Les statuts ne sont pas des certificats : P = mécanisme présent dans la source, recette souvent encore ouverte ; M = partiel/écart résiduel ; E = écart identifié ; V = preuve de qualification/décision externe requise. La conformité réelle nécessite les preuves de la [feuille de route](FEUILLE-DE-ROUTE.md), dont compilation du commit exact et tests physiques. Les mesures historiques, tests synthétiques et CI stable ne couvrent pas automatiquement la candidate expérimentale.
