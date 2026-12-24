# J2 — registre de preuves du 8 décembre 2026

Référence Android : bf7bde20db5fb87f8ea3989b455e8c71f5782abd, CI 79, run 48000479974.
Ce registre documentaire ne change ni le moteur, ni les exigences, ni les autorisations de publication.

## Windows
- Branche codex/jalon-2-windows, commit 8cc432517bf92bb3a9772eaa972bf05548d25c82, run 48025252797, job 147336159758 : success.
- Le workflow vérifie que seuls le script Windows et son workflow diffèrent de la référence Android. Les quatre ABI proviennent de CI 79.
- PowerShell natif, JDK 17, Gradle 8.14.8, lintDebug et assembleDebug, contrôle APK, zipalign 16 Kio, signature debug v2 : contrôles réussis selon le job.
- APK : 3508572 octets ; SHA-256 ab6540804e4d21a4af5ea32529cf146df1c8e417f5fea24c5478957278721457.
- Certificat debug SHA-256 : 0c134c22deee02d0468442b0188d3d210eadec955c04b20978325e3fe9a8aea8.
- Rapport : https://github.com/aurelien8485838/Pepouz/actions/runs/48025252797/artifacts/16151764109
- Les corrections Python et stderr restent à intégrer à la branche de recette principale. Les preuves binaires n'ont pas été téléchargées ni recalculées indépendamment. Pas de test physique ni signature officielle.

## H5
- Branche codex/jalon-2-h5-corpus, commit 9da5f08dbc9ee67b207b23bac972123ca4df0b29, run 48025909693, job 147338377043 : success, 330 tests (326 historiques + 4 nouveaux).
- Préqualification structurelle sans lecture du candidat ; ne prouve ni indépendance réelle, ni représentativité, ni droits, ni efficacité.
- Aucun corpus réel qualifié. Module à intégrer après contre-audit.

## H4
- Runs 48004031903, 48013173359, 48014865982, 48017199086 : échecs partiels de campagne, rapports conservés.
- Trois premières campagnes : 72/90 réponses ; DNS4EU 0/18. Quatrième : six échecs DNS4EU ; contrôle cURL HTTP/1.1 exit 35, Cloudflare HTTP 200.
- Cloudflare Security : blocage démonstratif A et AAAA avec EDE 16 constaté. CleanBrowsing : résolution observée, blocage non démontré avec les noms employés.
- Rapport dernière campagne : https://github.com/aurelien8485838/Pepouz/actions/runs/48017199086/artifacts/16147911540
- Pas de second réseau indépendant démontré, pas de qualification définitive ni activation.

## Décision
J2 ouvert : admission juridique des sources, corpus réels H5, H4 indépendant, renouvellement opérationnel, intégration et contre-audit restent nécessaires. Les 212 exigences demeurent inchangées.
