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

## Acquisition Ads — 16 décembre 2026 10:38 UTC

Run 49777026334 et CI470 49777026121 réussis, commit ce1ceb752b3655c03646307dfaf9b3a49fd4b266. Ancre PEM et DER conformes aux empreintes opérateur, pubcheck valide. Source https://adaway.org/hosts.txt SHA256 ab12df220d2c20e659b66e65f8a015cb4c6eafa863d7312c605d7efefbe93d55 ; corps 6538 domaines exacts, 151444 octets, SHA256 89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c ; attribution 46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301 ; PSL Temurin 17.0.21+2 SHA256 16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3. Reconstruction exacte réussie, zéro ligne incompatible, zéro domaine trop générique, deux lignes locales ignorées. Les fichiers temporaires ont été supprimés par le workflow ; conserver les pins et réacquérir à l'identique avant signature. Avis AdAway : CC BY 3.0, Kicelo et Dominik Schuermann, autres contributeurs dans historique. Licence https://creativecommons.org/licenses/by/3.0/ permet adaptation et redistribution sous conditions d'attribution, lien et indication des transformations, sans restrictions additionnelles. PSL utilisé uniquement pour validation, pas dans la distribution publique ; notice MPL 2.0 à conserver si transfert du PSL. Revue des droits tiers et correspondance amont exacte encore à documenter ; aucune permission de publication présumée. Préparer l'attribution de transformation distinctement des octets originaux. Verrous inchangés.

## Génération officielle Ads 1 — 16 décembre 2026

CI476 49794780316 verte. PSL opérateur vérifié localement avec le pin précédemment qualifié. Acquisition locale identique aux trois pins CI470. Signature hors ligne opérateur réussie ; preuve de possession obtenue par vérification indépendante des fichiers reçus avec openssl dgst -sha256 -verify (Verified OK), conversion PEM/DER identique, pubcheck valide. Corps 151444 octets, 6538 règles exactes uniques, SHA256 89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c. Manifeste SHA256 1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234, source adaway, séquence 1, expiration 1798634787138 (2026-12-30 12:46:27.138 UTC). Attribution originale inchangée. Paquet candidat ZIP SHA256 97bebacc9b2be8fe2d136e83321e0a59c9e1e5e70e717ec9aa03f6247aea6f7e vérifié, contient les quatre fichiers d'export inchangés et PEPOUZE-CHANGES.txt SHA256 1d11216b1d055270eea508658c190a8507d4cfbd11655035d35975c9b95c877a ; notice complémentaire de transformation et licence CC BY 3.0. Cette cinquième entrée est une extension documentaire du paquet candidat, non une sortie approuvée de l'exportateur strict existant. Adapter et tester son allowlist et les preuves de renouvellement avant automatisation. La licence déclarée permet redistribution sous conditions, sans garantie absolue de droits tiers. Accord de publication distinct requis. Aucun déploiement effectué, aucun verrou levé.

## Déploiement autorisé génération 1

Autorisation explicite opérateur reçue le 16 décembre 2026 pour publication du seul corpus à des fins de qualification, sans publication APK. Workflow 49801764005 réussi, commit 2223d72ef003e0c0a1c2feb7006ab08fafe9974a, CI478 49801763543 verte. Déploiement Cloudflare 74cad5b3-b8c1-4238-81ec-6c228a34675c à 12:57:11 UTC. Logs effectifs : cinq empreintes conformes, Verified OK, GENERATION_ONE_PUBLIC_EXACT_BYTES_AND_HEADERS_PASS. Quatre fichiers publics comparés octet pour octet via HTTPS, no-store, Age absent ou zéro, nosniff. Premier réseau GitHub qualifié pour ces contrôles ; rapport canonique et deuxième réseau opérateur restent à obtenir. Aucun verrou Android levé ; renouvellement et recette physique restent ouverts.

## Qualification réseau opérateur — génération 1

Rapport network-2 transmis par opérateur : checked_at_utc_ms=1797426591172, schema pepouz-j3-operational-candidate-v1, technical_checks=passed, strict-no-store, source adaway, floor 0, sequence 1, 6538 domaines, 151444 octets, expires_ms=1798634787138. Manifeste SHA256 1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234, corps 89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c, DER 416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10, PEM et PSL conformes aux pins officiels. Identité cohérente avec preuves effectives du déploiement GitHub 49801764005. Rapport communiqué sous forme de sortie PowerShell, origine réseau déclarative et non attestée cryptographiquement. Rapport canonique network-1 et comparaison automatisée restent à produire. Aucun verrou levé.
