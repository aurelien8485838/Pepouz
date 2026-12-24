# 21f121 — J2 : intégrité des corpus statistiques
Base locale 21f120 : SHA-256 du ZIP et du patch vérifiées. Base distante historique 446d920c16ceae4096880e4f516350065fdab3fe, CI75 ; non revérifiée durant cette intervention. Dépôt Git temporaire issu du ZIP, sans remote.

Défaut : les corpus de développement et validation acceptaient les suffixes publics, y compris privés et jokers, comme observations. Ces frontières de namespace ne constituent pas des sites indépendants. Refus explicite avec la PSL déjà vérifiée ; aucune suppression silencieuse de lignes. Les exceptions PSL valides restent acceptées. Aucun changement de seuil, d'activation, de dépendance, de permission ni d'APK.

Tests : 25 tests quality, 280 tests Pépouz’ Filter Lab complets, quatre contrôles Python obligatoires réussis. Avertissement ResourceWarning SQLite observé dans la suite historique, à examiner. Aucun corpus indépendant réel nouvellement qualifié, aucun test réseau, compilation APK ou JVM intégrale dans ce lot. J2 ouvert. Pas de push, publication, dépense ou signature officielle.
