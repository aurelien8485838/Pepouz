# Audit 21f52 — mise à jour APK et transmission à l’installateur

6 décembre 2026. Jalon 1/4, J1.11, Q46/A14. Base locale synthétique issue de 21f51, sept empreintes vérifiées. Distant stable `9e0ab33e49e714443559ada06283daa04d117543` inchangé, vérifié par comparaison ; pas de filiation distante revendiquée ni écriture distante.

## Modifications
- URI de transmission liée à la version, au SHA-256 et à la taille du fichier. Refus des anciennes URI, des modes d’accès autres que lecture et des offres remplacées. Validation du fichier au moment de son ouverture, sous le même verrou que la promotion.
- Invalidation du reçu avant révocation best-effort des droits et suppression du fichier. Notification annulée lors de l’invalidation, non répétée lors d’une vérification inchangée.
- Canal officiel limité au package officiel et aux versions stables syntaxiquement valides. Version expérimentale exclue avant accès réseau. Contrôles de signature, d’identité, de version, de taille et d’intégrité conservés. Confirmation par Android obligatoire.
- MainActivity transmet l’URI vérifiée et ignore le résultat asynchrone si l’activité ou l’écran n’est plus approprié. Aucune permission ni dépendance ajoutée.

## Preuves et limites
Journaux récupérés de la campagne précédente : `jvm-complete` et `experimental-complete` code 0, 67 groupes JVM, UpdatePolicy 10 105 assertions, UpdateHandoff 51 assertions sur doubles Android/transport. Confidentialité expérimentale 51, UI 102, CI statique 14, supply-chain 9, branding 29 ressources, chaîne vérifiée. Le contrôle historique de production échoue sur deux tests de configuration expérimentale (manifest et garde de génération) déjà présents sur la base 21f51 ; ils ne sont pas comptés comme réussis. Pas de nouvelle exécution JVM lors de la consolidation documentaire. Pas de compilation Android, CI expérimentale distante ni installateur réel ; descripteurs déjà ouverts non révocables par ce mécanisme. Vérifier la compatibilité effective de l’installateur, le canal officiel et la signature réelle aux jalons suivants. Matrice P56/M39/E10/V7 inchangée, pas de reclassement sur une seule preuve hôte.

## Suite
J1.10 rapports de panne opt-in et conservation ; contre-audit UI/UX. H1/H4/H5 et sources/hébergement restent ouverts. Version 1.9.6/35, publication verrouillée, quatre jalons.
