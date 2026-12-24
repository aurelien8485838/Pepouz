# Candidat 0.9.2 — consolidation 20 décembre 2026

Base distante examinée : 7ce610d6b54738401d1d354eb9db11c5c73d40a1, branche codex/jalon-2-recette.
Candidat signé identique, version 0.9.2/code 39, 2391411 octets. Pas de modification Android, de filtre, d'ancre, de permission ni d'APK.

## Travaux
- Canonicaliser la recette V3 validée physiquement : mesure avant redémarrage, identité de boot, fenêtre nominale 300 s (ADB en cours peut prolonger), contrôle propriétaire VPN et 12 sondes fixes avec consentement ; always-on seulement informatif. Recette ciblée séparée, aucune installation, aucun changement VPN automatique.
- Revue locale de deux rapports distincts et rapport de signature épinglé, validation recomputée des 36 cas, nonces distincts, deux phases PSS et déclarations visuelles, preuve du changement de boot et cohérence temporelle. Rapports d'origine inchangés. Impossible d'attester le même téléphone entre les sessions anciennes sans preuve indépendante ; aucun verdict opérationnel ni publication automatique.
- CI722 : deux timeouts CleanBrowsing sur domaine légitime. Les contrôles protection et routage ont réussi, mais la première tentative est restée rouge. Relance du seul job en échec (156270713465) réussie : Cloudflare légitimes 4/4 et protection 1/1, CleanBrowsing 4/4 et 4/4, routage protecteur 4/4, fabrique 3/3 ; neuf jobs requis au vert, publication ignorée. Aucun passage forcé ni changement de fournisseur.
- Tests locaux Python ciblés, autres suites Android non exécutées ici : SDK/NDK/Gradle/Javac/Cargo absents. Aucune nouvelle preuve physique créée.

## Commande de revue locale
Depuis le dossier scripts du dépôt ou le dossier de qualification dans lequel les deux scripts ont été installés :
```
python review-private-092-evidence.py --earlier PREMIER_RAPPORT.json --postboot RAPPORT_V3.json --signing verification.json --output REVUE-092.json
```
Le premier rapport est celui de la recette ayant réussi Wi-Fi/mobile/PSS/visuel puis échoué à REBOOT. Le rapport signé doit être le fichier JSON exact, sans édition ou conversion d'encodage. Aucun envoi.

## Portes restantes, regroupées
1. Qualification sécurité : CI DoH des deux fournisseurs sans défaut obligatoire ; tests contrôlés de domaines de démonstration et légitimes, pas de visite de site malveillant. Renouvellement G3 réel dans APK exact (expiration 1 janvier 2027 08:20 Paris), récupération attestée, Pépouz’ Filter Lab distinct. Pas de signature ni déploiement implicites.
2. Surcoût DNS : comparaison appariée sur appareil test, mêmes résolveurs approuvés et transport amont, réseau, type A/AAAA, état de cache, répétitions ; baseline instrumentée séparée, sans exposer la navigation personnelle. Ne pas soustraire Wi-Fi à mobile ni interpréter une série protégée comme surcoût. Mesurer médiane et extrêmes ; objectif <50 ms. Aucun résultat de baseline actuellement.
3. Compatibilité/mise à niveau : appareil de test distinct ou environnement contrôlé, préserver données et continuité du certificat ; pas de désinstallation du candidat courant. Tester notamment API 26 et appareil récent.
4. Endurance et batterie comparatives : reportées par PO, pas de waiver. Mesures hors charge et conditions reproductibles ; continuité VPN non prouvée par deux captures.
5. Admission J4 : vérifier toutes preuves exactes et écarts, documentation, canal direct, autorisation explicite de publication. Verrou release conservé.
