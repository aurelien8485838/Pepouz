# Pépouz’ — préparation du canal officiel et verrou de livraison

## État vérifié

CI730 (50665869837, 830f6b5f04b6ca70ce86f9d1133de5f8d4968c41) : 9 jobs requis réussis, deux ignorés ; construction Android/Lint, quatre ABI, dépendances, licences et recette DoH. Binaire de production privé 0.9.2/code 39 inchangé. Le probe Android de CI730 a été récupéré à partir de l'artefact expérimental 17382537042 ; SHA256 ZIP vérifié d'après les métadonnées GitHub : 3ce640eccc79ceb88788cc8d5e90393d4cbd6640d4ab8adcc749135b4fcaedad. SHA256 APK probe : 3d336078a1047a6b68ab44da30ec96d19179065be37565b1b60b6a5bec338657 (20 160 octets), conforme au fichier de somme de l'artefact et présence des marqueurs du nouveau probe dans DEX. Signature vérifiée par CI ; pas d'apksigner local. Ce probe test n'est pas le paquet officiel, ni l'ancien probe privé fr.pepouz.recette. Le script de mesure refuse tout autre hash. Pas d'installation physique réalisée ici.

## Signature et distribution

Le job historique release (verrouillé) réclamait des secrets de signature, construisait et publiait sur GitHub. Ces étapes sont retirées : job verrouillé à false, permission contents: read, aucun accès secret, actions, signature ou commande de publication, et échec explicite si activé. CI conserve les APK de développement et les vérifications existantes. L'inventaire des actions épinglées reste identique (31 références après retrait du bloc obsolète).

Le contrat actuel de Updates/UpdatePolicy est inchangé : GitHub API releases/latest, tag stable vX.Y.Z, exactement un asset officiel BloquePub.apk en état uploaded, URL du dépôt exact, taille <5 Mio, digest SHA256 API obligatoire, identité fr.bloquepub.app, versionName conforme, versionCode strictement supérieur, mêmes certificats, vérification à l'installation et consentement Android. Aucun contournement de signature. Le nom technique BloquePub.apk est historique et ne change pas le nom commercial Pépouz’.

Le nouvel outil hors ligne contrôle le rapport de signature 0.9.2 exact (digest indépendant, APK et source, version, certificat, corpus G3, expiration et absence d'autorisation), relit et vérifie l'APK signé avec les Build Tools Android, contrôle manifeste, signature, alignement et assets, génère la projection **simulée** de métadonnées stable et vérifie la cohérence du reçu/chemin de livraison. Aucun accès réseau, écriture de release, copie du binaire ou clé. L'outil ne peut ni autoriser une publication ni préparer un APK différent du candidat exact ; un futur candidat final exige ses propres empreintes et une revue du corpus actif.

Depuis un kit local contenant scripts/ :

    py -3 scripts/prepare-release-channel-review.py --apk CHEMIN_APK_SIGNE --signing-report verification.json --sdk CHEMIN_SDK --output RAPPORT-NOUVEAU.json

Construire le chemin de distribution réel de la version finale seulement après validation des écarts et autorisation explicite. Le contrôle de métadonnées est une répétition hors ligne : il ne démontre ni l'API GitHub publique réelle, ni l'installation in-app via ApkProvider, ni la mise à jour des appareils. L'APK de recette 0.9.2 n'est pas destiné à une publication.

## Tests et prochain chemin critique

9 groupes de contrôle de distribution (identité, rollback, digest, URL, doublons, expiration et verrou), 8 groupes de mesure hors téléphone ; action pins vérifiés. CI du nouveau commit à constater ; aucun changement Android de production. Qualifier la sonde réelle, la mise à niveau et la compatibilité physique, renouveler le corpus dans la fenêtre prévue à partir du 25 décembre, réaliser endurance/batterie reportées, puis revue finale et autorisation explicite. Aucun secret privé nécessaire pour la qualification de distribution.
