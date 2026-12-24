# Pépouz’ Filter Lab — surveillance opérationnelle G3 (18 décembre 2026)

Base distante 9386408b7399d278278776759d4ba951c8db8d8f (CI681 : 9/9).
CI680 : APK privé non signé construit, recette émulateur interrompue (ADB offline) ; CI681 reprend avec succès la recette sur le même code Android. Le candidat non signé CI680 reste la référence. Aucun changement Android dans ce lot.

## Automatisation privée
- Le rapport de collecte/reconstruction Ads reste inchangé. Le moniteur de l'hébergement est indépendant : il est exécuté même si l'acquisition AdAway/AdGuard échoue, uniquement après succès des tests hors ligne.
- Il réutilise la qualification HTTPS existante (routes statiques, empreintes G3, ancre officielle, RSA, non-progression et altération refusées). Il ne contacte aucun domaine répertorié dans les filtres.
- Le rapport JSON distingue la preuve HTTPS courante et la fenêtre de renouvellement de la référence G3. Un refus est conservé et rend la CI non verte. Une échéance proche avertit sans prétendre qu'un renouvellement a eu lieu.
- Référence G3 : expiration 1 janvier 2027, 08:20:48 Paris ; fenêtre dès le 25 décembre, 08:20:48 Paris. Créneau opérateur recommandé 26–28 décembre. Aucun changement de clé, de corpus, de plafond ni de fournisseur.
- Le déclencheur cron existant ne vaut pas preuve d'exécution planifiée : les workflows planifiés GitHub s'exécutent depuis la branche par défaut. La branche de développement reste privée, sans fusion ; la CI sur push qualifie le lot. Autonomie effective à mettre en service séparément.
- G4 nécessite la revue et la signature locale existantes puis une autorisation séparée avant tout déploiement. La référence du moniteur doit être mise à jour après revue indépendante de G4.
- AdGuard demeure une source de revue uniquement ; les licences, exceptions, vrais faux positifs et limites du format doivent être résolus avant admission. Aucune redistribution d'un corpus combiné.

## Preuves locales
364 tests Pépouz’ Filter Lab, 6 nouveaux tests de surveillance, 6 acquisition, 5 cycle, 7 AdGuard, 32 CI, 9 supply-chain ; politique actions et branding réussis. Octets signés G3 réels vérifiés hors ligne à une date de validité explicite ; altération refusée. Ce n'est pas une nouvelle preuve HTTPS réelle. CI privée demandée et autorisée par le PO ; résultat à constater.
