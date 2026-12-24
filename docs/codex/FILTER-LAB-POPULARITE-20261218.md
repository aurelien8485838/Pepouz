# Pépouz’ Filter Lab — contrôle indépendant de popularité (18 décembre 2026)

Base 739da6af3ecd11ee76eef5490bd1f5cf7c5f0f96. CI14 50390635139 réussie, artefact 17267729481 SHA256 f82eeff8dcde7d899a09b2f01c1bdd6c836f2960c27c06977e3cfcd604b10367 : liste G3 authentifiée et attribution inchangée, 616 ajouts / 7154 règles / 163822 octets, 51 exceptions non résolues, 178 conflits de base. Aucune signature, redistribution ou admission.

## Contrôle
- Source externe candidate-blind : classement Tranco, avec sélection top 100000 fixée avant comparaison. Voir https://tranco-list.eu/ et https://tranco-list.eu/methodology : le classement agrège des sources de popularité différentes et ne fournit pas de labels fiables de légitimité ou de malveillance. La provenance des listes tierces et les droits de redistribution restent distincts.
- Récupération HTTPS du dernier identifiant permanent, puis uniquement de la tranche de classement désignée par cet identifiant. La grammaire des rangs est vérifiée (ordre continu, effectif intégral, doublons refusés). Les noms hors grammaire DNS sont comptés, jamais considérés comme testés. Aucun accès aux sites classés.
- Comparaison des noms exacts de G3 et des ajouts sélectionnés, puis comptage distinct des domaines apparentés via le référentiel PSL non conservateur. Un domaine publicitaire peut légitimement être populaire ; la présence est une alerte de revue et l'absence ne démontre pas son innocuité. Le rapport donne des effectifs agrégés et l'empreinte du classement, sans exporter les lignes source ou les noms non publics.
- Refus de la qualification populaire en cas d'indisponibilité ou projection non admissible au format ; conserver le rapport de collecte et la surveillance G3 indépendante. Aucun ajout ni retrait automatique, aucun changement Android. Aucun taux de faux positifs déclaré.
- Le dépôt distant a été constaté public : les rapports publics sont limités aux agrégats, empreintes et contrôles publics fixes. La planification toutes les six heures doit être opérée sur la branche par défaut, sans fusion avec Android, sans clés ou publication. Le PO autorise désormais la poursuite sur le dépôt public.

## Preuves locales
364 tests du laboratoire, 6 nouveaux tests de popularité, 9 cycle dont deux nouveaux (classement synthétique complet 100000 lignes et échec conservé), 18 AdGuard, 32 CI, 9 supply-chain, branding et politique source réussis. Aucune acquisition Tranco réelle constatée à ce stade. Qualification réelle à effectuer sous visibilité autorisée.

## Finalisation sur dépôt public
Décision PO : maintenir la visibilité publique et finaliser Pépouz’ Filter Lab. Branche dédiée codex/filter-lab-final pour ne pas déclencher Android, rapports de refus assainis, contrôles hors ligne puis acquisitions publiques et surveillance G3. Aucun secret ni liste brute dans les rapports ou artefacts. La planification sur main doit pointer vers un commit qualifié immuable, sans fusion Android ni publication. La signature et le déploiement restent des actions opérateur séparées.

CI15 (50393318599) : 410 tests hors ligne réussis, G3 VERIFIED / NOT_DUE ; classement indisponible, échec explicite de la qualification populaire, rapport public conservé. Transport Tranco dédié : HTTPS épinglé à l'adresse DNS vérifiée, limite de taille et délai, Content-Length ou chunked non ambigu, redirection à chemin identique et même origine seulement. Diagnostic catégoriel sans détail externe ; 7 tests popularité, 10 cycle. Nouvelle CI nécessaire.
