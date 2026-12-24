# Pépouz’ — Dossier de recette 1.9.6/35 (20f2)

## Mode d'emploi
Ce protocole complète, sans remplacer, `../VALIDATION-RC.md`, `../TEST-BETA-1.9.0.md`, `../TEST-PERF-1.9.6.md`, `../TEST-TCP-ANDROID.md`, `../TEST-ENDURANCE-1.5.6.md` et `../VALIDATION-1.9.6.md`. Il ne contient aucun résultat physique. Remplir une copie de `RECETTE-20F2.tsv` par appareil et campagne, avec PASS, FAIL, NON TESTÉ ou BLOQUÉ ; préciser les preuves, conditions et anomalies. Un test non réalisé ne vaut jamais PASS. Les seuils de performance sont provisoires. Ne pas utiliser de données personnelles, domaines privés, IP personnelles, clés ou identifiants dans les preuves. Export volontaire uniquement. Aucune publication officielle.

## 1. Identité et conditions
- Commit candidat exact : … ; branche : … ; exécution CI : … ; SHA-256 APK : … ; certificat SHA-256 : … ; taille octets : … . Ne pas confondre 19o2 (CI 47577283343, commit 475eb98d5fbdeff6102dc765028e241594ee89ff) et le delta 20f2.
- Appareil, Android/API, ABI, version précédente, mode énergie, réseau Wi-Fi/mobile, DNS privé, date et état des listes, nombre d'exceptions, température approximative, scénario : … . Pas de données identifiantes.
- Cibles historiques : Redmi API36 arm64, ancien API26–28, autre constructeur récent API33–36 si disponibles. Quatre ABI compilées ne prouvent pas quatre ABI testées sur matériel.
- Installer l'artefact `Pepouz-test` de la CI du commit exact, après vérification de son empreinte. Les clés debug peuvent différer : ne pas désinstaller, effacer ou contourner la signature sans accord explicite et sauvegarde des réglages. Une migration impossible doit être signalée. Ne pas publier de fausse release officielle.

## 2. Contrôles sur ordinateur (avant appareil)
Consulter les huit jobs actifs, release ignorée ; examiner logs hôte, Rust/JNI, RustSec, licences, build Android, Lint, inventaires Maven. Le workflow actuel produit `Pepouz-test.apk` et son SHA-256 ; `Pepouz-Lint` contient les rapports. Vérifier le manifeste fusionné, package, version, API, ABI, signature debug, alignement ELF/ZIP 16 Kio et taille. Exemples depuis les outils SDK installés :

```powershell
Get-FileHash .\Pepouz-test.apk -Algorithm SHA256
# Comparer au fichier Pepouz-test.apk.sha256 fourni par la même CI.
& "$env:ANDROID_HOME\build-tools\35.0.0\apksigner.bat" verify --verbose --print-certs .\Pepouz-test.apk
& "$env:ANDROID_HOME\build-tools\35.0.0\zipalign.exe" -c -P 16 -v 4 .\Pepouz-test.apk
& "$env:ANDROID_HOME\build-tools\35.0.0\aapt.exe" dump badging .\Pepouz-test.apk
python scripts/check-tcp-apk.py Pepouz-test.apk
```

Adapter le chemin SDK et arrêter sur erreur ; vérifier le code retour de chaque commande. APK debug = recette, non signature officielle. Les preuves A-008 (audit élargi/provenance/empreintes approuvées/build strict/test négatif) et A-014 (licences humaines) restent obligatoires. Ne pas déverrouiller la release.

## 3. Parcours téléphone
1. Ouvrir Pépouz’, contrôler Accueil, Protection, Activité, Réglages, puis autorisation VPN refusée/acceptée, activation, pause confirmée, reprise et révocation depuis Android. Vérifier états et notifications réels, pas uniquement la couleur.
2. Dans Protection > Sites à autoriser : ajouter un domaine de test, rechercher, refuser doublon et saisie invalide, retirer avec confirmation, annuler, tourner l'écran avant application et reprendre le brouillon. Vérifier qu'un abandon ne change pas la protection. Appliquer explicitement, puis vérifier le filtrage réel. Tester une liste historique uniquement sur un profil de recette isolé. Vérifier que le brouillon ne survit pas à la destruction du processus (choix de confidentialité).
3. Dans Activité : vérifier les compteurs d'une session réelle, l'absence de faux historique, l'état sans tunnel et le diagnostic réseau. Dans Réglages : thème système/clair/sombre, notifications, mise à jour, informations et confidentialité. Vérifier rotation, fond/retour, paysage, textes 130 % et 200 % si disponibles, TalkBack, navigation et zones tactiles ; tester animations désactivées et économie d'énergie.
4. Dans Tests et audits : lancer sans consentement réseau, examiner résultats et SKIP attendus, annuler, relancer ; vérifier les sept étapes, absence de succès artificiel et déverrouillage des commandes. Lancer les autotests cyberprotection DNS séparément. Tester le bilan téléphone, les permissions et l'annulation en quittant l'écran. Pour une campagne réseau, recueillir un accord distinct avant de cocher le consentement.
5. Tester copier/partager/enregistrer uniquement après aperçu et confirmation ; annuler le choix de destination, tester un fournisseur indisponible sur profil isolé, importer une référence valide puis un fichier incompatible. Vérifier qu'aucun export n'est lancé en arrière-plan sans action explicite, et que les rapports ne contiennent pas de données privées. Les références importées ne sont pas authentifiées ; la comparaison n'est pas une preuve de performance.

## 4. DNS et récupération (accord réseau préalable)
Termux non exclu du VPN, dnsutils disponible, VPN actif. Utiliser les commandes historiques de TEST-BETA-1.9.0 :

```sh
dig +notcp +time=10 +tries=1 @10.231.0.2 example.com A
dig +tcp +time=10 +tries=1 @10.231.0.2 example.com A
dig -6 +notcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA
dig -6 +tcp +time=10 +tries=1 @fd42:4250::2 example.com AAAA
```

Pour chaque canal : succès sur domaine autorisé, blocage sur domaine effectivement inscrit dans la liste historique (p.ex. doubleclick.net si présent), exception explicite et retrait ; noter deltas de compteurs avant/après. Une réponse AAAA sur UDP4 ne prouve pas IPv6. Répéter en Wi-Fi et mobile si disponibles. Pas de trafic excessif. Tester exclusion, veille, mode avion puis reconnexion, Wi-Fi/mobile, reboot, DNS privé strict, portail captif et révocation ; mesurer jusqu'au premier succès DNS, pas seulement l'icône. Restaurer les réglages et retirer les exceptions de test. Ne pas désactiver de protection nécessaire ; aucun test sur un réseau non autorisé. Les tests internes ne prouvent pas le passage TUN. Le filtrage DNS ne couvre pas tous les DNS chiffrés d'applications tierces.

## 5. Performances
Suivre TEST-PERF-1.9.6 et TEST-ENDURANCE-1.5.6 : mêmes conditions, trois essais repos et activité par version si comparaison possible, 30 min puis 2 h puis 24 h. Exporter volontairement chaque rapport avant remplacement. Pour batterie, pas de recharge ni USB, comparer temps écran/usages/réseau ; ordre inversé lorsque possible. PSS processus entier, échantillons ponctuels, P50/P95 et maximum observé ; trous et changements de tunnel signalés. Latence : même résolveur et mêmes requêtes, distinguer chaud/froid et témoin. Reprise : du changement contrôlé au premier succès. Le surcoût batterie est celui du téléphone entier, pas du VPN isolé. En cas d'impossibilité de comparer, mesurer la candidate seule et ne pas conclure au gain.

| Indicateur | Seuil provisoire | Résultat |
|---|---|---|
| APK universel | < 5 Mio (5 242 880 octets) | NON TESTÉ |
| PSS repos | < 50 Mio | NON TESTÉ |
| PSS activité | < 80 Mio | NON TESTÉ |
| Surcoût DNS médian | < 50 ms | NON TESTÉ |
| Reprise | < 10 s | NON TESTÉ |
| Batterie sur 24 h | < 2 points comparatifs | NON TESTÉ |

## 6. Décision
Ne pas promouvoir en cas de défaut bloquant, preuve manquante ou objectif manqué sans analyse et décision humaine documentée. Vérifier la signature officielle et la continuité des mises à jour en environnement contrôlé. La liste spécialisée de cyberprotection reste non active (fournisseur et ancre de confiance absents) : décision PO sur son périmètre avant promotion ; ne pas la présenter comme opérationnelle. Publication verrouillée. Les critères ne constituent pas une certification de sécurité.
