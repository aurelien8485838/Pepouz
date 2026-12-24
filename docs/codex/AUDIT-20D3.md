# Lot 20d3 — Confidentialité des exports

Base 20d2 : trois empreintes SHA-256 conformes, 455 fichiers. Distant non revérifié dans cette passe ; dernier commit connu 475eb98d5fbdeff6102dc765028e241594ee89ff. Aucun push.

## Correction
ReportIo conservait une référence au tableau mutable fourni par l'appelant jusqu'à son écriture asynchrone. Une modification après soumission pouvait donc changer les octets exportés. Test déterministe avec barrières : AssertionError Report IO 38 avant correction ; 52 assertions OK après correction. Copie défensive après acquisition du verrou et avant démarrage du worker ; limite existante de 2 Mio, libération du verrou en cas d'échec préservée. Aucun incident réel de divulgation démontré, ni mutation observée dans l'appelant actuel. La copie supplémentaire peut atteindre 2 Mio ; pas de gain mémoire revendiqué. La garantie concerne les mutations après retour de la soumission, pas une mutation concurrente pendant la copie.

## Revue ciblée
Manifest : sauvegardes et trafic clair désactivés ; exclusions cloud/transfert ; centre de tests non exporté, services VPN/job protégés par permissions système, fournisseur APK non exporté et autorisation URI limitée au chemin prévu. Tests de confidentialité existants inchangés. ReportIo ne journalise pas les données ni la destination, conserve le consentement et les limites existantes. Revue statique, ne prouve pas l'absence de fuite ni les garanties des fournisseurs de documents externes. Le nettoyage des fichiers après arrêt brutal et les tests physiques restent à examiner lors de la recette.

## Validation
Suite JVM complète code 0, AuditReportIoTest 52 assertions dont 5 nouvelles, 254 tests Python dont 34 confidentialité, branding 29 ressources/47 XML et supply-chain réussis. Pas de SDK/Gradle/Cargo/ADB sur PATH. Compilation Android/Lint du delta, tests physiques et mesures mémoire ouverts. Pas de modification des permissions, dépendances, moteur VPN/DNS, branding, version 1.9.6/35 ou verrou de publication. Prochain : 20e finition UI/UX puis consolidation et recette ; contre-audit ciblé, pas de certification de sécurité.
