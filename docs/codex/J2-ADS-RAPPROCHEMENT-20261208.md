# J2 Ads — rapprochement des sources natives 2026-12-08

Sources effectivement lues, révisions et chemins :
- easylist/easylist / 5dede7c7aaa5077087844a482747ebc9ead0a529 / easylist/easylist_adservers.txt
- easylist/easylist / 5dede7c7aaa5077087844a482747ebc9ead0a529 / easyprivacy/easyprivacy_trackingservers_general.txt
- AdguardTeam/AdguardFilters / b1c12477b8a074c297cce2d3318e126e49e613bb / BaseFilter/sections/adservers.txt
- AdguardTeam/AdguardFilters / b1c12477b8a074c297cce2d3318e126e49e613bb / SpywareFilter/sections/tracking_servers.txt

Résultat de l'intersection exacte des hôtes syntaxiquement valides, sans modificateur : {"easyAds":46134,"easyTracking":555,"adguardAds":675,"adguardTracking":1500,"adsOverlap":115,"trackingOverlap":104}.

Le filtre agrégé AdGuard DNS (2ccc54f7c5676cba7d892072cc721cd0bd3574c3) déclare explicitement incorporer EasyList/EasyPrivacy : interdit comme preuve indépendante de ces listes. Les fichiers natifs AdGuard portent une licence GPL v3 au dépôt ; leurs en-têtes décrivent un contexte tiers, pas une autorisation de blocage DNS global. L'intersection est un ensemble de pistes à examiner, pas un C3. Vérifier historique et provenance au niveau de la règle, exceptions des deux projets, PSL, scope, droits et compatibilité des licences avant toute production. Une intersection ne démontre ni indépendance ni exactitude. Ne pas utiliser ces mêmes données pour valider la performance. Aucun domaine exporté, aucune publication ni changement de gate.
