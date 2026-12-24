# Pépouz’ 1.6.3 — confidentialité et durcissement Android

Candidate 1.6.3 / versionCode 25, préparée à partir de la branche `codex/preparation-1.6.2`, commit `b935bdadf2a25655a714d62badab4d879917a49f`. `main` reste en 1.6.1 ; ne pas appliquer ce patch sur main. Ne pas promouvoir sans recette physique et CI propre. Publication officielle toujours verrouillée.

## Preuves de la base 1.6.2 consolidée

CI [47092137602](https://github.com/aurelien8485838/Pepouz/actions/runs/47092137602) : les sept jobs actifs ont réussi, release ignorée. Logs : 276312 assertions Java, 17 Python, 7 tests Rust et 48 échanges DNS JNI avec `-Xcheck:jni`, quatre ABI et quatre segments ELF LOAD alignés par ABI. Le job RustSec 144203568607 a exécuté `cargo +1.93.1 audit --deny warnings --file experimental/smoltcp/Cargo.lock`, chargé 1597 avis, analysé 45 paquets et réussi sans avis affiché. Les neuf alertes heapless historiques ne sont plus affichées. L'installation du scanner signale encore pin-project-lite 0.2.17 yanked (verrou du scanner). Node DEP0005 Buffer() reste visible lors du téléchargement. Aucun avertissement Node20 retrouvé dans les sept journaux.

Artefacts 15711331632 (APK), 15712175740 (Lint), 15712820372 (Cargo.lock) : SHA256 des ZIP identiques aux empreintes GitHub et CRC valides. Cargo.lock exporté identique au verrou de la base locale. Lint XML debug/release : 0 erreur, 4 avertissements historiques chacun (2 IconXmlAndPng, 2 MonochromeLauncherIcon). APK debug extrait : 2443645 octets, SHA256 `944f61ed3fa38b797f28fa445a181ec99719fd6e1b4cd8e8d807f0b93674bee6`, signature v2 confirmée par la CI. Intégrité ZIP, classes/machines ELF et placement des bibliothèques non compressées sur offsets de 16 Kio vérifiés localement. Pas de nouvelle vérification cryptographique locale faute d'apksigner. APK non publié officiellement ; la signature debug peut différer de celle d'un APK déjà installé.

## Inventaire de sécurité Android

Les sept permissions existantes sont conservées et testées : INTERNET (DNS DoH, filtres et mises à jour), ACCESS_NETWORK_STATE (reprise/diagnostics), FOREGROUND_SERVICE et FOREGROUND_SERVICE_SPECIAL_USE (VPN visible), POST_NOTIFICATIONS (notifications VPN/mises à jour), RECEIVE_BOOT_COMPLETED (jobs persistants), REQUEST_INSTALL_PACKAGES (installation manuelle de mise à jour existante). Aucune permission de stockage, localisation, contacts, identifiant matériel ou liste globale des paquets. La requête de visibilité des applications lançables sert aux exclusions utilisateur. Aucune nouvelle dépendance.

| Composant | Exposition conservée | Justification |
|---|---|---|
| MainActivity | Exportée | Entrée LAUNCHER, aucune commande privilégiée issue d'extras externes |
| TestCenterActivity | Non exportée | Diagnostics internes |
| DnsVpn | Exporté, BIND_VPN_SERVICE | Intégration VPN Android ; contrôle VpnService.prepare avant établissement |
| RefreshJob | Exporté, BIND_JOB_SERVICE | JobScheduler système |
| ApkProvider | Non exporté, délégation restreinte | URI APK explicite, lecture seule ; refus insert/update/delete |

Sauvegarde cloud désactivée (`allowBackup=false`, `fullBackupContent=false`), exclusions de tous les neuf domaines disponibles pour cloud et transfert Android 12+. Cleartext interdit par le manifeste, HTTPS du résolveur et des téléchargements inchangé. Pas de preuve d'absence de comportement spécifique à un constructeur Android. Les exceptions et exclusions restent dans les préférences privées ; filtres et APK dans filesDir, staging de filtres dans cacheDir, endurance dans AtomicFile privé. Pas de chiffrement applicatif supplémentaire ; sandbox et protections Android ne protègent pas d'un appareil compromis. Les résolveurs distants voient les domaines qu'ils résolvent ; GitHub/AdGuard reçoivent les requêtes nécessaires aux actualisations existantes. Aucun envoi automatique de rapport, aucune télémétrie.

## Corrections de la candidate

- Les textes de campagne, notes et rapport en attente ne sont plus insérés dans `onSaveInstanceState`. Le brouillon est conservé en mémoire via l'objet de non-configuration, sans référence Activity. Les notes ne sont pas sauvegardées par la vue ; les résultats sélectionnables ne sont pas sauvegardés par la vue. Les choix manuels et case réseau non textuels restent restaurables. Une campagne active est interrompue en cas de recréation comme auparavant. Après mort du processus, le brouillon non exporté peut être perdu : c'est volontaire, annoncé à l'écran. Un retour d'export sans brouillon n'écrit aucun rapport et affiche un message ; le sélecteur peut avoir créé un fichier vide. L'endurance persistée et les rapports déjà exportés restent inchangés.
- `PrivacyUi` mutualise l'exclusion de l'autofill et la demande de non-apprentissage du clavier (API26+) pour les observations et les exceptions de domaines. Les boutons de copie du diagnostic et du rapport complet marquent le presse-papiers comme sensible avant copie. Android 13+ peut masquer l'aperçu. Ces indicateurs sont des demandes au système/clavier, pas un chiffrement ou un contrôle de toutes les applications. Une sélection/copie manuelle du texte ne passe pas forcément par ces boutons.
- Android 13+ : l'aperçu de l'activité dans les applications récentes est désactivé sur les deux activités ; les captures manuelles restent possibles. Aucune protection d'aperçu équivalente ajoutée sur API26–32 pour ne pas bloquer les captures de recette.
- Le centre rappelle les champs présents et le fait que le destinataire ou fournisseur de fichier choisi peut conserver le rapport. Pas de partage automatique, pas de permission URI persistante. L'export .txt demande le mode `wt` (écriture/troncature), signale les erreurs et libère la référence au rapport en attente après résultat ou échec de lancement. La compatibilité avec les fournisseurs de fichiers doit être testée sur Android.
- La délégation URI est limitée par le manifeste au chemin exact `/Pepouz.apk` (`grantUriPermissions=false` + `grant-uri-permission`), tout en conservant le partage temporaire en lecture seule à l'installateur. Pas de modification de la vérification de signature/version du moteur de mise à jour (jalon 1.7.0).
- Le nettoyage existant au démarrage de MainActivity supprime aussi le téléchargement APK partiel abandonné, sous le même verrou que `Updates.check`. Révocation des droits de lecture si un APK devenu invalide est effectivement supprimé. Pas d'effacement du cache de filtres ni des rapports utilisateur. Le nettoyage ne s'exécute pas avant l'ouverture de l'activité principale.

## Contrôles et limites

Les 276312 assertions Java historiques, 17 tests Python historiques et 12 tests Python de politique Android passent (tests de mutation de manifeste et contrats de source). Le test de politique est appelé en CI avant le build Android. Il ne valide pas le manifeste fusionné, les callbacks Android ni la sécurité d'un système compromis. JDK local 21.0.12.1 ciblant Java 17 ; Python 3.13.5. Branding, politique de la chaîne et diff vérifiés. Rust, Gradle, SDK/NDK et apksigner absents : aucun nouveau résultat RustSec, Rust/JNI, Lint, signature ou APK 1.6.3 revendiqué. Aucun changement dans les sources du moteur, lockfile, règles DNS ou assets visuels. Déclenchement CI ajouté pour `codex/preparation-1.6.3` ; release toujours désactivée.

## Recette physique avant promotion

1. Sur 1.6.2 consolidée : Termux non exclu, quatre commandes UDP/TCP v4/v6, exemple autorisé, blocage explicite, exception ; transitions Wi-Fi/mobile, veille et reprise. Voir HISTORIQUE.md. Tester sans désactiver une protection indispensable. Mesurer les compteurs, PSS et latence. Conserver les rapports locaux.
2. Sur 1.6.3 : saisir une observation fictive non sensible et faire pivoter l'écran ; vérifier restauration mémoire et interruption explicite si une campagne était en cours. Refaire en tuant le processus depuis le système lorsque le sélecteur d'export est ouvert (ne pas forcer l'arrêt du VPN pendant un test réseau) ; aucune écriture du brouillon perdu, message explicite si résultat délivré. Vérifier annulation du sélecteur puis nouvel export.
3. Copier diagnostic et rapport, contrôler l'aperçu Android 13+ ; coller volontairement dans un éditeur local. Tester partage vers une cible locale, export .txt, relecture complète et remplacement d'un fichier. Vérifier que l'endurance sauvegardée reste disponible après relance. Vérifier le clavier, les applications récentes et les exceptions après rotation. Les captures volontaires restent possibles.
4. Vérifier la compatibilité des mises à jour avec signature identique et accès lecture de l'installateur à l'URI exacte ; tester une URI inconnue et une ouverture en écriture depuis une application de recette non privilégiée (refus attendu), sans exposer de clé. Si aucun APK officiel supérieur signé n'est disponible, indiquer non testé. Ne pas déverrouiller la publication.
5. Rejouer les tests VPN, les actualisations de filtres et l'endurance 30 min/2 h/24 h dans les conditions historiques. Les mesures physiques, la CI, Lint et les éventuels avertissements nouveaux conditionnent la promotion.

## Références officielles Android

- https://developer.android.com/privacy-and-security/risks/secure-clipboard-handling
- https://developer.android.com/reference/android/view/inputmethod/EditorInfo#IME_FLAG_NO_PERSONALIZED_LEARNING
- https://developer.android.com/reference/android/app/Activity#setRecentsScreenshotEnabled(boolean)
- https://developer.android.com/reference/android/app/Activity#onRetainNonConfigurationInstance()
- https://developer.android.com/guide/topics/manifest/provider-element
- https://developer.android.com/guide/topics/manifest/grant-uri-permission-element

La base ZIP provient de la consolidation locale vérifiée ; les fichiers préexistants modifiés dans ce patch ont été comparés à leurs SHA Git distants. La divergence documentaire historique de CHARTE-V2.pdf reste dans le ZIP (version du dossier de reprise) ; le patch ne touche pas ce PDF. Pas de push, fusion ou publication par cette session.
