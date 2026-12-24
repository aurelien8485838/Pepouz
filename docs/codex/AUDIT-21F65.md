# 21f65 — qualification du classement des pannes, porte J1

Base locale 69b516940841e643094ff9e973f870b69450d517 (archive 21f64). Aucun distant configuré dans cette copie ; état distant non vérifié. Aucun push, publication, endpoint, clé, consentement ni collecte activés.

## Réalisation
CrashExitWindow : classificateur pur et borné de métadonnées de sortie (horodatage et motif uniquement). Refuse fenêtre incohérente, horloge reculée par rapport au dernier seuil, événements futurs, ordre incorrect, entrée nulle, fenêtre saturée potentiellement tronquée. Ignore motifs autres que REASON_CRASH (4) et REASON_CRASH_NATIVE (5), événements antérieurs au seuil de consentement/consommation et événements expirés. Les événements partageant un horodatage sont comptés dans la même fenêtre. Aucun accès Android, trace, réseau, stockage, texte libre ni enregistrement global. Test ajouté au runner expérimental, garde de non-activation étendue au candidat (aucune référence depuis autre classe de production). Ce classificateur ne garantit ni exhaustivité de l'historique OS, ni déduplication d'une source défectueuse, ni durabilité du curseur : ce sont des préconditions du futur adaptateur.

Référence : https://developer.android.com/reference/android/app/ApplicationExitInfo ; API 30+ ; motifs 4 et 5. Android 8–10 (API 26–29) ne disposent pas de cette API. Ne pas installer de handler improvisé ni lire les tombstones pour contourner cette limite.

## Tests
JVM ciblée CrashExitWindow 47 assertions, CrashReports 407 assertions ; confidentialité expérimentale 54 tests, UI 105, branding 29 ressources verrouillées. Pas de build Android, de suite complète, ni de qualification distante. Le contrôle de confidentialité a initialement rejeté la référence du candidat au TTL de CrashReports ; l'autorisation reste strictement limitée à ce fichier isolé, et toute référence au candidat depuis une autre classe de production est désormais interdite.

## Porte de clôture et blocages externes
- Corpus : obtenir deux corpus réels et licences, PSL indépendant, tailles conformes et preuves de revue ; ne pas tronquer le CERT. Q10/Q18/Q41/A13 restent E.
- Distribution : hébergement candidat Cloudflare Pages, routes réelles, deux clés distinctes détenues par l'opérateur hors ligne, seeds frais, continuité de signature et renouvellement. Q39/Q45 restent E. L'interdiction de publication empêche actuellement l'activation d'un hébergement public ; qualification privée préalable possible seulement avec environnement réel fourni.
- Rapports : Q78/A06/A07 restent E. L'API 30+ est un candidat de source, pas une capture activée. Le consentement session seul ne permet pas de rapport interprocessus ; une nouvelle politique doit prévoir consentement persistant et retrait robuste ou confirmation préalable à la récupération, avec borne de version d'installation, consommation atomique et comportement explicite en erreur disque. La classification pure n'assure pas ces garanties. Aucun collecteur réel ni preuve de rétention distante. Pour API 26–29, dégradation explicite de la fonctionnalité ou solution distincte qualifiée ; ne pas modifier la compatibilité VPN.
- H4/H5, canal APK : preuves réelles, critères et identité du signataire restent ouverts. Aucun transfert réel. Le contre-audit individuel des 112 exigences reste incomplet.

Matrice P59/M37/E9/V7 inchangée. Jalon 1 NON CLOS. La règle de non-publication est conservée. La recette Android appartient à J2/J3, mais les prérequis opérationnels ci-dessus appartiennent à J1.
