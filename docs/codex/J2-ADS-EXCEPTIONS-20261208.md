# J2 Ads — premier criblage des exceptions, 2026-12-08

Révisions EasyList 5dede7c7aaa5077087844a482747ebc9ead0a529 et AdGuard b1c12477b8a074c297cce2d3318e126e49e613bb. Lecture réelle des quatre fichiers de blocage cités dans J2-ADS-RAPPROCHEMENT-20261208.md et de onze fichiers d'exceptions :
- easylist/easylist_allowlist.txt
- easylist/easylist_allowlist_dimensions.txt
- easylist/easylist_allowlist_general_hide.txt
- easylist/easylist_allowlist_popup.txt
- easyprivacy/easyprivacy_allowlist.txt
- easyprivacy/easyprivacy_allowlist_international.txt
- BaseFilter/sections/allowlist.txt
- BaseFilter/sections/allowlist_stealth.txt
- SpywareFilter/sections/allowlist.txt
- SpywareFilter/sections/cookies_allowlist.txt
- SpywareFilter/sections/mobile_allowlist.txt

Calcul en mémoire : 219 candidats distincts (115 Ads, 104 tracking), 4591 hôtes d'exception ancrés distincts, 8 conflits exacts/parent/enfant, 211 restants pour revue. 616 lignes @@ non interprétées par cette extraction. Ce nombre n'est pas une preuve d'absence de conflit : les règles cosmétiques, contextuelles, regex, jokers, options et exceptions non ancrées ne sont pas intégralement interprétées. Aucun domaine exporté ni admis. Le module de recherche reproduit le criblage par intersection de deux fichiers et liste d'exceptions ; ne modifie pas la production ni la porte C3. CI à vérifier.
