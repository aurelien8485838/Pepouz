> **Arbitrage ultérieur prioritaire :** [simplification du 7 décembre 2026](ARBITRAGE-PO-2026-12-07-SIMPLICITE.md). Les obligations de rapports de panne distants ci-dessous sont historiques ; les tests embarqués sont réservés aux versions de développement.

# Rapports de panne consentis — contrat candidat, 21f57

J1.10, Q78, A06, A07. Le PO a validé un envoi facultatif, désactivé par défaut, sans historique de navigation et avec une conservation distante maximale de 30 jours sauf incident encadré. Cette spécification technique provisoire ne vaut pas qualification d'un serveur. Aucun collecteur, écran de consentement ni transport réel n'est raccordé à l'application 21f53.

## Données et stockage

`CrashReports` n'accepte qu'une catégorie fermée (panne Java non interceptée ou panne native). Aucun `Throwable`, texte libre, pile d'appels, message, domaine, URL, fichier, identifiant d'installation, compte, modèle d'appareil ni adresse n'est fourni à la politique. Les catégories ne sont pas encore reliées à une source de pannes fiable. Ne pas installer de gestionnaire global improvisé, ne pas intercepter une erreur native pour prétendre pouvoir reprendre, ni effectuer de blocage disque/réseau sur un thread en cours de crash.

Le futur corps de rapport version 1 est exclusivement :

```json
{"schema":1,"versionCode":35,"java":2,"native":1}
```

Les deux compteurs saturent provisoirement à 255 chacun. La date de première observation sert exclusivement à la péremption locale ; elle ne figure pas dans le corps transmis. Une agrégation est liée à une version de l'APK ; changement de version, horloge reculée ou expiration à 24 h la rend intransmissible. Cette durée est un plafond d'admissibilité à l'envoi, **pas** une garantie d'effacement physique dans les 24 h si le processus/JobScheduler n'est pas exécuté. Prévoir une purge à la maintenance même si le réseau est indisponible. Les compteurs de panne ne sont pas des compteurs publicitaires ni des rapports de test exportables.

`LocalCrashReportStore` utilise une seule préférence privée canonique, `crash_report_policy/state_v1`, avec un commit synchrone confirmé hors thread UI. Les snapshots ambigus ou incohérents sont refusés ; aucun enregistrement au premier accès sans consentement. Les sauvegardes Android sont déjà désactivées dans le manifeste. Le futur raccordement doit utiliser une instance unique, un seul propriétaire de la préférence dans le processus, sans accès direct par les autres composants.

## Consentement et retrait

Aucun consentement déduit de l'installation, d'une autorisation VPN, d'une exportation manuelle, ni d'une mise à jour. Afficher, dans l'espace avancé uniquement, le but, les champs effectivement envoyés, le destinataire, les métadonnées réseau, la durée de conservation et le retrait. Une confirmation explicite, facultative, sans case précochée ; ne pas dégrader les protections en cas de refus. Toute modification substantielle du schéma ou du destinataire nécessite une nouvelle qualification du consentement. Ne pas proposer une activation fictive en l'absence de service réel.

Le retrait confirmé remplace le snapshot par un état désactivé vide. Une erreur de lecture/écriture verrouille les opérations de collecte et d'envoi dans le contrôleur courant. La défaillance d'écriture du retrait doit être présentée comme telle, jamais comme une révocation confirmée : un état précédent peut subsister sur disque et réapparaître après redémarrage. Avant activation réelle, concevoir et qualifier le traitement de ce cas, le rétablissement sûr et les changements de processus. Une requête déjà transmise ne peut pas être annulée rétroactivement ; le retrait et la transmission sont sérialisés. Ne jamais bloquer l'interface en attendant le transport.

## Transport et conservation

La politique accepte un adaptateur de transport injecté uniquement pour les essais. Aucun adaptateur de production ni URL n'existe dans 21f53. L'absence de transport empêche le consentement positif et tout enregistrement. Un rapport admissible est consommé par commit **avant** l'unique tentative d'envoi ; une erreur de transfert n'entraîne pas de renvoi de ce même agrégat. Arbitrage technique provisoire : accepter une perte plutôt que des retransmissions incontrôlées ; réévaluer si nécessaire avec une recette de disponibilité. La future maintenance doit limiter le débit et la fréquence, et rester indépendante du filtrage. Le transport qualifié devra être borné, annulable, TLS authentifié, sans redirection inter-origine, sans identifiant publicitaire, sans données en URL, sans journalisation des corps ; réponse bornée et vérification du statut de réception. Ne pas ajouter de permissions ni dépendances non approuvées.

Exiger avant activation : hébergeur et responsable du traitement identifiés ; contrat et politique de confidentialité revus ; réception limitée au schéma strict et aux plages numériques ; TLS et limites anti-abus ; minimisation des IP et métadonnées au niveau proxy, journaux et sauvegardes ; preuve de suppression sous 30 jours y compris répliques et politique d'exception encadrée ; accès administratifs limités, tests de rétention avec horloge contrôlée et procédure d'incident. Une adresse IP peut être visible pendant la communication ; ne pas promettre un anonymat absolu. Le serveur ne doit pas recevoir ni conserver de données de navigation.

## Porte de clôture J1.10

Les primitives, leur stockage et les tests hôte de consentement, expiration, version, corruption et concurrence sont réalisés. Restent ouverts : source de panne fiable compatible Android 8+, capture minimale, choix du transport/serveur et qualification de la conservation, raccordement de l'opt-in et du retrait, maintenance et preuve d'absence de transmission sans accord, preuve du retrait après erreur de disque. Recette réelle Android aux jalons 2–3. Aucun envoi réel autorisé avant cette porte. Le jalon 1 reste ouvert.

## Mise à jour 21f57
Transport HTTPS candidat, sans URL configurée, testé par doubles (76 assertions) ; statut 204 exigé, redirections refusées, délais coopératifs et non échéance dure. Purge locale indépendante du réseau. Autorisation en mémoire de session exigée : un consentement disque ancien ne permet ni collecte ni envoi après reconstruction du contrôleur ; une nouvelle confirmation explicite efface le précédent agrégat. Retrait désarme immédiatement la session même si commit échoue. Cette option conservatrice implique perte des rapports interprocessus et consentement répété si le contrôleur est recréé : arbitrage ergonomique et capture fiable à résoudre avant activation. Aucune garantie de suppression physique en erreur disque. Aucun raccordement Android ni endpoint réel. Tests politique 407, stockage 72, transport 76 ; suites JVM réussies.

## 21f65 — source système candidate
Le classificateur isolé CrashExitWindow traite uniquement les motifs numériques Java/native et les horodatages, dans une fenêtre bornée après consentement et consommation. 47 assertions hôte. ApplicationExitInfo est disponible à partir d'Android 11/API 30. Aucun appel à cette API, aucun handler de crash ni collecte ne sont raccordés. L'adaptateur doit vérifier l'époque de version, la complétude disponible, la consommation atomique, le consentement interprocessus et le retrait avant tout envoi. API 26–29 : solution qualifiée ou limitation explicite à arbitrer. La source système peut omettre des événements ; aucune promesse d'exhaustivité.

## 21f73 — récupération candidate
CrashRecovery sépare le consentement courant de la fenêtre versionnée enregistrée. Une nouvelle confirmation explicite est indispensable, y compris pour reprendre une fenêtre antérieure ; aucune lecture historique avant autorisation. La fenêtre est consommée avant toute tentative de transport ; le recul de l’horloge, le changement de version et les erreurs de stockage sont traités de manière conservatrice. Le stockage durable et l’adaptateur Android restent à réaliser. Le retrait échoué ne peut pas garantir l’effacement sur disque ; aucun ancien état ne suffit à autoriser un nouveau processus. Reconfirmation répétée : limitation ergonomique à arbitrer avant activation, pas une satisfaction du consentement persistant automatique.
