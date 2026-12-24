# Lot 20d2 — récupération DNS et revue des mises à jour

Base : archive 20d1, trois SHA-256 vérifiés. Distant confirmé 475eb98d5fbdeff6102dc765028e241594ee89ff, arbre 12824b1d3810867afb10f92a4fb0206cb23ec67a ; CI antérieure au delta local. Aucun push.

## Défaut reproduit et corrigé
Un résultat positif d'une requête ordinaire encore en cours peut réinitialiser le circuit de reprise pendant qu'une ancienne sonde est active. Après trois nouveaux échecs, une nouvelle sonde peut démarrer. L'échec tardif de l'ancienne sonde effaçait alors le booléen de verrouillage de la nouvelle. Après le délai de cinq secondes, une requête supplémentaire partait vers l'amont malgré la nouvelle sonde encore active. Régression déterministe avec trois threads, six barrières et horloge simulée : ancien code `AssertionError: Recovery 342` ligne 46 ; après correction `344 assertions de reprise OK`.

Le verrou est désormais identifié par un objet unique alloué seulement pour une sonde ; seul son propriétaire peut le libérer en cas d'échec ou d'interruption. Les réinitialisations sur succès et changement de réseau, le traitement des compteurs d'échecs tardifs et les délais existants sont conservés. Une sonde ancienne peut encore être en cours physiquement après un succès ; ce correctif n'est pas une garantie d'unicité physique absolue sur plusieurs générations de reprise. Aucun changement de route, cache, règles, exceptions, permissions ou dépendances.

## Revue des mises à jour
Lecture de Updates, UpdatePolicy, ApkProvider et Net : validation stricte de la publication, taille bornée, SHA-256 avant parsing, paquet/version/certificats correspondants, reçu et promotion sous moniteur, validation avant remise du descripteur, flux HTTPS bornés. Aucun changement dans cette passe. Ces contrôles ne prouvent pas la sécurité totale ni la résistance à toutes les coupures physiques ; recette de promotion interrompue, signatures Android et relance restent nécessaires. Revue ciblée, pas de qualification exhaustive des mises à jour.

## Preuves
Suite JVM complète code 0, RecoveryTest 344 assertions, 254 tests Python (94 UI, 34 confidentialité), branding 29 ressources et 47 XML, supply-chain réussis. Java hôte uniquement ; Gradle/Cargo/ADB non disponibles sur PATH. Compilation Android/Rust/Lint du delta, tests de changement Wi-Fi/mobile et coupures physiques ouverts. Pas de mesure de performance ni de fuite mémoire dans ce lot. Version 1.9.6/35, publication verrouillée. Prochain : 20d3 confidentialité et sécurité résiduelle.
