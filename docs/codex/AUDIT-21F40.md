# Audit 21f40 — mise en conformité V1.0

Date : 6 décembre 2026. Version 1.9.6 / 35, copie expérimentale seulement. Jalon 1 ouvert.

## Référence et mandat

Les cinq fichiers du manifeste 21f39 passent SHA-256. Base locale synthétique a0b0433b77877fcc6681277f4015d2d90baa87f3, sans lien de parenté revendiqué avec GitHub. Branche distante de référence `codex/preparation-1.9.6` vérifiée en lecture seule au commit 9e0ab33e49e714443559ada06283daa04d117543. La CI historique 47650000391 ne couvre pas ce delta. Aucun push.

Les 94 décisions initiales et 18 arbitrages sont inscrits dans CAHIER-DES-CHARGES-V1.0.md et CONFORMITE-V1.0.tsv. AGENTS, spécification UI/UX et feuille de route révisés, quatre jalons conservés. Le registre est une première revue de présence/écart source, pas un certificat de conformité : P = présence source, M = partiel, E = écart, V = validation externe/physique. Base P47/M38/E20/V7 ; après delta P48/M42/E15/V7. Approfondissements au fil des corrections.

## Correctifs et choix de mise en œuvre

- Régression reproduite : exception publicitaire sur malware.example également bloqué par le flux sécurité, ancien moteur autorise (exit 1), nouveau bloque (exit 0).
- FilterIndex publie deux couches immuables, exceptions distinctes, décision ALLOW/ADVERTISING/SECURITY. Sécurité prioritaire en cas de double blocage ; désactiver une couche n'annule pas l'autre. Expiration maintient le filtrage publicitaire. Les anciennes exceptions ne sont jamais migrées implicitement vers la sécurité. Les surcharges moteur permettent une liste d'exceptions sécurité explicite, non raccordée à la persistance ou à l'UI Android : aucune dérogation utilisateur nouvelle en exploitation.
- Réutilisation de la représentation compacte publicitaire lors du renouvellement sécurité ; la somme brute des domaines des deux couches est bornée à 400 000, chevauchements compris, et les exceptions à 400 000 cumulées. Le plafond de la liste de sécurité est inchangé. Choix conservateur : peut rejeter un corpus auparavant admissible après déduplication globale ; réévaluer sur corpus qualifié et mesures physiques. Les mesures d'index et rapports comptent les entrées par couche, chevauchements possibles. Deux recherches peuvent accroître le coût ; aucune promesse de gain.
- Accueil : texte exact « Vous êtes protégé » pour tunnel prêt et deux couches actives, suppression des lignes redondantes dans cet état ; avertissement si des exclusions utilisateur sont effectivement appliquées au tunnel. Exclure une application du VPN contourne les deux filtres ; ne pas assimiler cette exclusion à une exception publicitaire. Clarification du libellé de cette dernière. Aucun nouveau bouton, permission, dépendance, clé ou endpoint ; ressources graphiques officielles conservées.
- Tests historiques adaptés lorsque leur oracle imposait l'ancienne politique d'exception commune, et nouvelles assertions de parité différentielle et de transitions/cache. Une première vérification statique de confidentialité a échoué sur un motif textuel de remise à zéro ; ordre rétabli sans supprimer l'assertion historique. Campagnes finales réussies.

## Preuves

- Régression ancienne/nouvelle isolée : exit 1 attendu puis exit 0.
- scripts/test.sh : code 0, 63 groupes JVM ; 50 452 assertions SecurityDomainFeed (+15 109), 169 RuleRuntime (+8), 135 cache/générations (+28), 79 publication, 85 stockage, 39 coordinateur, 634 état accueil.
- scripts/test-experimental-feed.sh : code 0 ; 38 bootstrap, 26 renouvellement, 82 contrôleur, 576 intégration (8 x 72), 31 démarrage sur doubles Android.
- UI : 100 tests statiques (+2) ; confidentialité expérimentale 47 ; CI 14 ; supply-chain 9 ; politique 27 références actions/6 actions épinglées/44 paquets registre ; branding 29 ressources verrouillées et 47 XML. Toutes réussies. Les contrôles statiques ne compilent pas les activités ni le service Android.
- Benchmark hôte synthétique, 8 constructions réussies, payload compact 6 756 205 octets ; allocations cumulées mesurées 9 334 016 octets sur 7 essais après premier passage. Ce n'est pas le PSS Android, ni une preuve de performance réseau ; durées non comparées (conditions concurrentes).

## Blocages et suite

Jalon 1 non clos. Exceptions sécurité : stockage et UI avancée avec avertissement/confirmation restent à raccorder. Compteur publicitaire cumulé et persistant non implémenté (classification seulement). Pause 5 min, arrêt durable séparé, signature des listes publicitaires, renouvellement automatique spécialisé, hébergement, rapport de panne opt-in et distribution APK restent ouverts ou partiels. Snapshot expérimental expire le 13 décembre 2026 ; aucun endpoint réel approuvé, aucune clé permanente ajoutée. A-008 Maven et A-014 licences restent ouverts. SDK/Gradle/Cargo/ADB non disponibles : aucun build Android/Rust/JNI, Lint, nouvelle CI, APK ou recette physique. Pas de publication. Prochain travail regroupé : exceptions sécurité et comptage exact, puis autonomie des listes signées et cycle pause/démarrage. Version 1.9.6 / 35 inchangée.
