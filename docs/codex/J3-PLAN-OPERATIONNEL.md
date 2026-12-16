# J3 — Plan opérationnel consolidé, 15 décembre 2026

Base vérifiée : CI 424, 98f80ffa74490217546d7c21aa5a36c4ad9072eb, neuf jobs obligatoires réussis. APK privé CI 423 livré ; SHA-256 568be993f06266b984ef95e9ebd517faec33b3311d7cbf88a4ba0dc73b5ab77d. Ce binaire expérimental ne vaut pas admission opérationnelle.

## Chemin critique

1. En parallèle : recette physique CI423 (rapport exporté, puis sondes indépendantes et mesures selon J3-RECETTE-PHYSIQUE.md) ; revue des droits du corpus exact et du PSL ; clarification des conditions CleanBrowsing et validation des deux résolveurs depuis la France.
2. Opérateur : créer une ancre Ads officielle sur poste de confiance hors ligne via create-ads-signing-key.py ; sauvegarde privée chiffrée hors dépôt ; transmettre exclusivement les éléments publics et empreintes pour revue. Ne pas réutiliser la clé jetable de recette.
3. Choisir et autoriser un hébergement HTTPS statique sans frais. Cloudflare Pages est candidat, pas approuvé ; retenir les deux routes fixes et contrôler le cache, les journaux et la continuité. Ne pas publier de corpus sans revue des droits et accord distinct.
4. Acquérir le corpus actuel via acquire-j3-adaway.py, conserver provenance et attribution, revoir les empreintes exactes ; la fixture historique CI (876b53bb871310275bd3bab2b1f840b9bc3e13fa) n'est pas la source de renouvellement.
5. Préparer la génération 1 via prepare-j3-offline-delivery.py, puis export-j3-static-hosting.py et sa commande verify. N'envoyer au serveur que le répertoire public explicitement vérifié. Réserver la signature à la fenêtre proche du déploiement.
6. Après autorisation, vérifier les octets servis via check-j3-operational-candidate.py sur deux réseaux indépendants ; comparer les rapports et faire vérifier leur origine. Préparer la génération 2 via prepare-j3-renewal.py --package ; contrôler continuité, refus de signature invalide, expiration, panne et absence de retour arrière.
7. Revue indépendante de la configuration Android et des assets, admission DNS distincte, puis seulement modification des verrous APPROVED et APPROVED_ROUTE avec les preuves requises. Recompiler et qualifier le véritable APK opérationnel ; recommencer les essais physiques pertinents sur ce binaire.

## Actions opérateur incompressibles

- Création et sauvegarde de la clé officielle hors ligne.
- Autorisation de l'hébergement et de la distribution après revue des droits.
- Essais sur téléphone et réseaux français réels ; preuve d'indépendance des réseaux.
- Validation des conditions du fournisseur DNS secondaire. Utiliser la demande déjà rédigée dans J2-ADMISSION-DNS-20261209.md ; aucune réponse ou autorisation présumée.

## Critères de passage

Aucune clôture J3 sur la seule CI. Exiger preuve du renouvellement réel, admission des deux fournisseurs DNS, absence de repli silencieux non filtrant, qualification physique et preuves de performances selon référentiel actif. Les constats antérieurs de PSS élevé et zéro blocage observé doivent être réévalués ; ne pas conclure sur un compteur seul. Les objectifs de taille et performances ne sont pas abaissés. J4 regroupe la revue finale, les régressions restantes et la livraison ; aucun changement de branding ou ajout de fonctions secondaires sans nécessité.

Aucune clé officielle, aucun compte, aucun déploiement, aucune approbation ni publication créés par ce document. Aucun coût autorisé.

## Décisions PO — 16 décembre 2026

- Cloudflare Pages gratuit retenu sous réserve de qualification technique ; aucun achat ni publication de corpus autorisés par cette décision seule. Documentation : https://developers.cloudflare.com/pages/functions/pricing/ ; https://developers.cloudflare.com/pages/configuration/headers/ ; https://developers.cloudflare.com/pages/platform/limits/. Projet statique uniquement. Vérifier les réponses réelles, cache et disponibilité sur deux réseaux avant admission.
- Demande CleanBrowsing autorisée et envoyée à support@cleanbrowsing.org le 16 décembre 2026, sujet « Free public Security DNS in a free Android application ». Réponse non encore reçue ; aucune permission présumée, aucun abonnement.
- Préparation du dossier de distribution autorisée après revue des droits. Le fichier AdAway déclare CC BY 3.0 (https://github.com/AdAway/adaway.github.io/blob/master/hosts.txt) ; conserver attribution, notices, provenance et transformations. Examiner le snapshot exact et les éventuels droits tiers avant distribution. Ne pas confondre licence du fichier et licence du logiciel.
- Base technique CI459 (49722188828), commit 2575317f53f2c324ad380805f0074ffac7adb63c, succès. APK physique CI455 : 45 PASS, 0 FAIL, 4 SKIP, 0 WARN, 34 INFO ; 302 traitements UDP4, 141 blocages, 0 échec ; pas de preuve de couverture publicitaire globale. PSS comparatif arrière-plan non terminé, endurance non démontrée. Mesures harmonisées ensuite dans CI459 ; gain physique non attesté.
- Restent : création de l'ancre officielle sur poste de confiance hors ligne, création du projet Pages par opérateur authentifié, acquisition et revue exacte du corpus et PSL, qualification HTTPS et DNS depuis la France, renouvellement réel, recette physique finale. Verrous inchangés.

## Qualification Cloudflare — 16 décembre 2026

Projet pepouze-filters.pages.dev créé par le PO ; jeton Pages enregistré dans les secrets GitHub. Run 49761163973, commit a785859d943e8abc95de08df49ba91f2c5213610 : authentification et lecture du projet réussies, six GET de trois fichiers synthétiques HTTP 200, longueurs attendues, no-store et nosniff, Age absent ou zéro. Les premiers HTTP 403 ont disparu avec un User-Agent descriptif. CI Android 465 (49761163520) réussie. Ne vaut pas qualification cryptographique, seconde connexion indépendante ni autorisation de publier. Aucun changement de fichiers hébergés dans ces runs. Routes retenues : https://pepouze-filters.pages.dev/signed-advertising-domains.txt et https://pepouze-filters.pages.dev/signed-advertising-manifest.txt. L'opérateur doit encore créer l'ancre officielle hors ligne et valider les droits du snapshot exact ; réponse CleanBrowsing non reçue lors de la consultation.

## Ancre publique Ads officielle — 16 décembre 2026

Création hors ligne par le PO, rapport pepouz-ads-anchor-v1 reçu avec PEM et DER publics exclusivement. Contrôles indépendants OpenSSL : pubcheck valide, RSA 3072 bits, conversion PEM vers DER identique octet pour octet, SHA-256 PEM e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36 et DER 416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10 conformes au rapport opérateur. PEM conservé dans docs/codex/anchors/ads-public.pem pour revue, pas dans les assets actifs. Clé privée non reçue ; sauvegarde opérateur à confirmer. Preuve de possession par signature du corpus à venir. Aucun verrou d'admission modifié, aucune publication autorisée. Prochaine étape : acquisition et revue des droits du snapshot exact, puis signature locale et qualification.
