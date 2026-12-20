# Pépouz’ — projet Android, candidat privé 0.9.2

**État : développement et qualification, pas de version publique finale autorisée.** Le candidat privé officiel 0.9.2 (versionCode 39) a été signé localement par le propriétaire ; il est distinct des APK expérimentaux de CI. Voir [état et preuves](docs/codex/ETAT.md) et [préparation de distribution](docs/codex/AUDIT-092-CANAL-OFFICIEL.md). Les sections par version plus bas constituent des archives de développement, pas une description de la version actuelle.

Pépouz’ associe un filtrage DNS publicitaire local et une cyberprotection DNS distante, sans root, compte, abonnement ni publicité intégrée. Android 8 (API 26) minimum déclaré ; la compatibilité physique de tous les modèles n'est pas encore qualifiée. Le VPN local route les adresses DNS virtuelles, pas l'intégralité du trafic : il ne fournit pas d'anonymat, n'inspecte pas les contenus HTTPS, ne remplace pas un antivirus et ne bloque pas toutes les publicités ni toutes les menaces.

Le profil officiel privé utilise Cloudflare Security et CleanBrowsing Security (secours indépendant) pour les requêtes autorisées, et le corpus publicitaire signé G3. Les fournisseurs DNS voient les requêtes transmises ; l'hébergeur HTTPS du corpus et GitHub voient les requêtes de maintenance. Pépouz’ n'intègre pas de télémétrie générale ni de journal des domaines visités. Les cycles de renouvellement sont conditionnés par Android et la disponibilité réseau ; les rapports de recette sont locaux et exportés volontairement.

La signature APK officielle est exclusivement locale sur le PC du propriétaire. Aucune clé de production en CI. Les artefacts de CI sont des outils de qualification ; ils ne sont pas un canal officiel de téléchargement de l'application. Aucun APK privé n'a été publié.

## Identité officielle Pépouz' — Branding V2.8

Développé par Le Dépanneur Numérique — https://www.ledepanneurnumerique.fr. Contact unique : pepouz.app@gmail.com. © 2026 Le Dépanneur Numérique — Tous droits réservés. Utilisation commerciale de l’application interdite, sous réserve des droits accordés par les licences des composants tiers.
Ancien nom commercial : Pépouze (historiquement BloquePub). Nouveau nom exact : Pépouz', slogan « Naviguez l’esprit tranquille. ». Les identifiants Android/JNI, le dépôt GitHub, la clé de signature et le contrat de fichiers de mise à jour historiques restent inchangés. Voir `docs/branding/V2.8/INTEGRATION.md`. Les anciens visuels V2 sont archivés hors des ressources Android. Migration BR4 validée sur hôte uniquement ; compilation, recette physique et publication non réalisées.

## Version 1.7.0 — mises à jour vérifiées

La candidate conserve le dépôt et le paquet historiques. Les métadonnées de release stable GitHub doivent identifier un APK unique, déjà téléversé, de taille exacte inférieure à 5 Mio et portant un digest SHA-256. Un reçu privé est enregistré uniquement après vérification ; les APK anciens sans reçu sont rejetés et peuvent être téléchargés à nouveau. L’installation exige une nouvelle vérification locale de l’empreinte, du paquet, des versions et des certificats ; le fournisseur de contenu refuse les fichiers non vérifiés. Voir `AUDIT-1.7.0.md`.

## Version 1.5.3 — interface, arrière-plan et réveils TCP
Les ressources visuelles V2 restent identiques. Les images de l’accueil sont détachées à `onStop` et rechargées à `onStart`; les textes inchangés ne sont plus réappliqués. L’accueil cesse toujours son rafraîchissement lorsqu’il est en pause et utilise 2 s lorsque le VPN est stable, 5 s lorsqu’il est arrêté et 1 s en transition. Les workers TCP au repos vérifient leur moteur toutes les 1 s (contre 250 ms), mais les files de paquets et réponses les réveillent immédiatement; les sessions actives gardent la cadence maximale de 20 ms. Le centre de tests permet une comparaison mémoire volontaire premier plan/écrans masqués, avec CPU processus et delta de cycles TCP. Aucun suivi continu ni transmission automatique. Voir `AUDIT-1.5.3.md` et `docs/TEST-PERF-1.5.3.md`.

## Version 1.5.2 — réduction du pic mémoire de chargement
Téléchargement des filtres vers un fichier temporaire privé borné à 16 Mio, validation avant remplacement atomique, fusion des règles dans les ensembles déjà analysés et compactage directement dans un tableau de références. L’index compact final et le rapport v2 sont conservés. Le téléchargement HTTPS reste hors verrou; les analyses et constructions sont sérialisées. Voir `AUDIT-1.5.2.md` et `scripts/benchmark-loading.sh`.

## Version 1.5.1 — index compact et rapport v2
Index exact trié, stockage compact sans objet par règle retenue, diagnostics de mémoire Android, cache, percentiles bornés et catégories de paquets rejetés. Voir `AUDIT-1.5.1.md` et `docs/TEST-PERF-1.5.1.md`. Correctif cumulatif depuis 1.4.3 incluant 1.5.0.

## Nouvelle version 1.5.0 — première optimisation
Le cache DNS ne copie plus le tableau de requête lors des consultations synchrones. Les clés stockées restent copiées, les réponses restent indépendantes et les identifiants DNS sont restaurés. Le texte de consentement HTTPS du centre de tests est externalisé dans les ressources Android (SetTextI18n). Voir `AUDIT-1.5.0.md` et `docs/TEST-PERF-1.5.0.md`.

## Version 1.4.3 — centre de tests
Depuis l’accueil, ouvrir « Centre de tests complet ». Campagne hors ligne par défaut : 12 contrôles Java, 4 contrôles JNI (48 échanges synthétiques), 2 contrôles DNS HTTPS facultatifs avec consentement. Les mêmes tests natifs sont utilisés par CI et par l’application. Les diagnostics réels du tunnel, une recette manuelle à 17 points, la durée, la mémoire PSS, le CPU du thread de test et la batterie sont disponibles dans un rapport texte exportable volontairement. Les tests internes ne traversent pas le VPN; les contrôles de bout en bout nécessitent une autre application. Aucun résultat à 100 % ni attribution de batterie ne sont revendiqués. Voir `docs/TEST-CENTER-1.4.3.md`.

## Version 1.4.2
Le chemin de décision DNS commun UDP/TCP est isolé dans `DnsPolicy` et directement testé. Après une résolution autorisée (cache ou HTTPS), le filtre courant est consulté de nouveau avant le retour de la réponse : une règle nouvellement activée peut bloquer cette réponse. Ce contrôle ne garantit pas une atomicité avec l’écriture TUN ultérieure. 1 329 nouvelles assertions couvrent la liste intégrée, les domaines témoins, exceptions, cache, changement de règle concurrent, erreurs et compteurs. Voir `AUDIT-1.4.2.md` et `docs/TEST-FILTRES-1.4.2.md`. Aucun résultat de navigation physique n’est revendiqué.

## Architecture 1.4.1 conservée
Un seul produit : `fr.bloquepub.app`, avec DNS UDP et TCP (IPv4/IPv6) et un APK universel incluant les quatre ABI natives. Les anciennes variantes et les workflows à deux APK sont retirés. `Pepouze-test` est le seul APK de test distribué par CI. Debug et Release contiennent le même moteur; Release reste non publiée. Les filtres 1.4.0 et le branding V2 sont conservés.

En cas de défaillance TCP détectable, les deux workers TCP sont désactivés pour le tunnel courant, le moteur UDP reste disponible, le statut et la notification indiquent une protection UDP uniquement. Les paquets TCP vers les résolveurs virtuels ne sont pas transmis à un DNS tiers, peuvent expirer, et certaines applications peuvent perdre la résolution. Un arrêt/réactivation du VPN permet une nouvelle tentative. Un crash natif fatal n'est pas récupérable dans le même processus. Ne pas considérer ce repli comme une garantie de connexion ni de blocage complet. Le VPN ne capture que ses adresses DNS virtuelles.

Migration : conserver le paquet historique `fr.bloquepub.app`; désactiver et désinstaller séparément l'ancienne variante `.tcp` si installée. Les réglages de cette dernière ne sont pas migrés. Une signature identique est nécessaire pour mettre à jour le paquet principal; les signatures Debug CI peuvent changer et imposer une réinstallation avec perte des réglages. Ne jamais contourner la vérification Android.

Voir `AUDIT-1.4.1.md`, `VALIDATION.md` et `docs/TEST-UNIFIE-1.4.1.md`. Les anciens rapports et protocoles (y compris les documents 1.3.6 et 1.4.0 et la note d'intégration V2) sont conservés comme historique : leurs instructions de variantes séparées sont obsolètes.

## Actualiser le dépôt GitHub existant depuis Windows
Ne pas réinitialiser Git, ni forcer de push. Base de cette version : `1a653140526657781f842d972e44b38e7fcf1b0f`. Utiliser `Pepouze-1.5.3.patch` depuis le dépôt existant (la 1.5.2 est déjà intégrée). Vérifier `git status --short` et `git rev-parse HEAD`, puis `git apply --check chemin-du-correctif`, `git apply chemin-du-correctif`, `git diff --stat`, `git add .`, `git commit -m "Pepouze 1.5.3 UI lifecycle and idle TCP polling"`, `git push`. Si le correctif ne s’applique pas, ne pas forcer. Le ZIP complet est une alternative; ne pas écraser le dossier `.git`.

## Filtrage 1.4.0
Lecture commune des règles et exceptions, prise en charge des lignes hosts IPv4/IPv6 avec plusieurs domaines, normalisation stricte des règles, limites de 16 Mio/4096 octets par ligne/400 000 entrées uniques par ensemble. Les lignes surdimensionnées sont ignorées; une liste téléchargée de moins de 1 000 blocages uniques est rejetée. Index immuable compacté par suffixes, exceptions prioritaires, instantané construit avant remplacement du fichier et publication en mémoire. Les règles invalides et modificateurs non pris en charge restent ignorés. Les gains sur une liste réelle, la mémoire et l'efficacité publicitaire ne sont pas encore mesurés. Voir `AUDIT-1.4.0.md` et `docs/TEST-FILTRES-1.4.0.md`.

## Diagnostics et stabilité 1.3.6
Bouton Diagnostic réseau (local) : compteurs de traitements et blocages par UDP/TCP et famille IP, erreurs, moyenne/max de traitement, rejets de file, événements TCP perdus, sessions actives, PSS du processus. Instantané passif copiable sur action de l’utilisateur, aucune télémétrie; voir `docs/DIAGNOSTICS-1.3.6.md`. Les compteurs sont réinitialisés à chaque nouveau tunnel, y compris une reprise. La mesure de mémoire est effectuée hors du thread d’interface, à la demande.
Pools UDP (4 threads, 32 tâches en attente) et TCP (2 threads, 8 tâches en attente) distincts; la file TCP applique un délai maximal d’attente de 2 s avant rejet, sans compter le temps de résolution. Cache/résolveur encore partagés. Requêtes DNS TCP pipelinées traitées en série, sans file non bornée. Le bouton de partage prématuré est retiré. État de vérification des filtres et APK plus explicite; HTTP 404 sur l’API de la dernière release est signalé comme aucune publication accessible.

## GitHub Actions
Ouvrir https://github.com/aurelien8485838/Pepouze/actions. Après le push, le workflow unique `Android CI — Pépouz'` doit tester Rust/JNI, compiler et contrôler l'alignement ELF des 4 ABI, puis construire et contrôler Debug et Release (Lint, APK universels, zipalign 16 Kio, signature Debug et taille < 5 Mio). Un seul artefact APK de test `Pepouze-test` (APK + SHA-256), rapport `Pepouze-Lint`; artefacts intermédiaires natifs réservés à la compilation. Le job release reste ignoré. Le futur fichier signé `BloquePub.apk` conserve son nom technique pour les mises à jour historiques.

## Compilation Windows locale
GitHub Actions est la voie recommandée. JDK 17, SDK Android 35, Build Tools 35.0.0 (34.0.0 aussi installé en CI), Gradle 8.14.8 et AGP 8.13.2 (CI 1.9.2 réussie), JAVA_HOME et ANDROID_HOME/PATH; Rust 1.93.1 et NDK 27.2.12479018 pour les quatre bibliothèques. Le script `scripts/build-windows.ps1` exige les quatre bibliothèques `app/src/main/jniLibs/<ABI>/libbloquepub_tcp_spike.so`, générées à partir des sources du même commit; il ne fabrique pas Rust sur Windows. Voir le workflow pour les commandes et options d'alignement. Aucun binaire natif, clé ou Gradle Wrapper binaire n'est inclus dans le ZIP source. Ne pas réutiliser une bibliothèque non vérifiée. Le script de recette Windows exige également Python 3.11+ et `ANDROID_HOME` ou `ANDROID_SDK_ROOT` (Build Tools 35.0.0), active explicitement le mode expérimental et refuse toute variable de signature officielle. Il ne construit que Debug ; Lint, contenu universel, taille, alignement, signature de recette et SHA-256 sont contrôlés. La provenance des quatre bibliothèques et la recette physique restent à établir séparément.

## Mises à jour et sécurité
Filtres toutes les 6 h (JobScheduler; périodicité indicative); APK toutes les 24 h sur réseau non facturé; vérification manuelle possible. Les tâches peuvent être différées par Android. Téléchargement HTTPS de la dernière release stable. Contrôles de taille, empreinte SHA-256 obligatoire (digest fourni par l’API GitHub ; pas de repli sur le fichier checksum), identifiant de paquet, certificats actuels identiques, versionName conforme au tag et versionCode supérieur. Android vérifie encore la signature lors de l'installation. Notification puis installation via l'interface Android après consentement et autorisation d'installer depuis Pépouze. Aucun contournement de la sécurité Android. Le téléchargement est automatique, l'installation ne l'est pas. Les anciennes règles restent si la mise à jour est rejetée. Source de filtres distante : https://github.com/AdguardTeam/AdGuardSDNSFilter (GPL-3.0); la liste distante complète n’est pas incluse dans ce ZIP ; la liste locale de 22 domaines et les ressources tierces restent à documenter (voir docs/AUDIT-LICENCES.md). Le filtre ne comprend qu'un sous-ensemble des règles DNS simples et exceptions sans modificateurs.

Ne jamais communiquer la clé de signature officielle ni la publier sur GitHub. `scripts/create-key.ps1` sera utilisé seulement après validation; une clé privée durable et sauvegardée hors ligne sera nécessaire. La signature debug ne garantit pas la continuité avec les futures versions officielles. Aucun secret de signature n'est inclus.

## Limites
Un seul VPN à la fois. Pas de filtrage universel des annonces intégrées aux mêmes domaines que le contenu, ni de blocage YouTube garanti. DNS privé/DoH intégré aux applications, fragmentation IP, certaines extensions IPv6 et portails captifs restent à tester ou non pris en charge. Le moteur TCP intégré accepte quatre connexions par famille, une requête DNS en traitement par connexion; le surplus pipeliné est conservé dans une lecture de 4096 octets maximum, le reste étant laissé au transport. Pipelining natif validé en CI sur 1.3.6 (32 échanges); nouvelle CI 1.4.1, retransmissions et cas limites sur appareil restent à vérifier. Ne pas activer le blocage des connexions hors VPN. HyperOS peut restreindre le fonctionnement de fond. Les compteurs mesurent les requêtes, pas les publicités visibles. Les mises à jour des filtres sont autonomes; de nouvelles versions du logiciel nécessitent intervention de développement.

## Tests et sortie
`bash scripts/test.sh` exécute les tests Java; `python3 scripts/test-ci-checks.py` teste les contrôles d'APK/ELF. `TESTS.txt` contient les résultats réellement exécutés localement. Les archives de rapports d'audit antérieurs sont conservées à titre historique. La 1.3.5 a compilé sur GitHub; l’utilisateur a constaté l’installation, l’activation, des blocages et une connexion Internet fonctionnelle sur Redmi. Les deux APK 1.3.6 corrigés ont été générés, signés en debug et contrôlés en CI. Aucun test TCP Android contrôlé, mesure RAM/batterie ou test physique 1.4.0 n’a été réalisé. Les deux workflows 1.4.0 ont réussi selon GitHub. La CI 1.4.1 a réussi (run 46992526260); les essais physiques 1.4.1 et 1.4.2 restent à réaliser. La CI 1.4.2 reste à exécuter. Ne pas publier avant les critères de `VALIDATION.md`.

## 1.5.4 — Cache et latence distante
Les rapports V2 distinguent les consultations HIT, ABSENT, EXPIRED et BYPASS, ainsi que l'occupation estimée du cache (256 entrées et 512 Kio maximum selon son estimateur). Les requêtes non admissibles, notamment EDNS, restent exclues; les en-têtes sont vérifiés avant de parser le nom. Le cache réutilise la question analysée à l'insertion. Les appels au résolveur distant ont leurs propres compteurs et histogrammes de durée (bornes supérieures, -1 si aucune donnée). Une réponse DNS syntaxiquement valide avec SERVFAIL n'est pas une exception de transport; les compteurs d'échecs DNS par canal restent distincts. Aucune durée de réseau réelle n'est mesurée par les tests avec horloge simulée. Aucun domaine ou paquet n'est journalisé.

## 1.5.5 — Compatibilité IPv6 bornée
Base GitHub : `4af6dcd1b4384d48902c3432e75d279fb02f7004` (CI 1.5.4, run 47003212980). Le parseur commun UDP/TCP accepte uniquement les en-têtes IPv6 de remplissage (Hop-by-Hop en première position, Destination Options), et les fragments atomiques (offset et M à zéro, bits réservés à zéro). Au maximum trois en-têtes, pas de doublons et ordre conservateur. TCP vérifie les adresses virtuelles, le port, la longueur et le checksum du segment avant de retirer ces en-têtes pour smoltcp. Pas de réassemblage, de routage, d'AH/ESP, de jumbogrammes ou d'options inconnues. Le contrôle UDP du checksum reste inchangé. Les réponses sont des paquets IP ordinaires. Ce changement ne garantit pas la compatibilité de tous les réseaux IPv6. Tests Java synthétiques, worker avec moteur simulé; validation Android et JNI de cette version en CI à effectuer. Le centre de tests et le branding ne sont pas modifiés.

## 1.5.6 — Endurance locale
Le centre de tests propose des campagnes passives de 30 min (intervalle cible 1 min), 2 h et 24 h (intervalle cible 5 min). Une seule campagne à la fois, sans wake lock, réseau supplémentaire ou service additionnel. Les mesures sont effectuées sur un thread dédié, avec un maximum de 291 échantillons. Le dernier rapport est sauvegardé localement dans un fichier privé atomique, remplaçable et effaçable hors campagne. Le rapport V2 inclut l'endurance; une campagne interrompue par l'arrêt du processus n'est pas reprise et son dernier point sauvegardé est identifié comme incomplet lors de la prochaine ouverture du centre. Le rapport n'est pas un journal de navigation. Les intervalles non observés sont indiqués; les échantillons et les compteurs ne garantissent pas la disponibilité continue. Voir `docs/TEST-ENDURANCE-1.5.6.md` pour le protocole et les limites.

### 1.6.0 — Sécurité DNS et HTTPS
Contrôles structurels des réponses DNS, restrictions des URL HTTPS et contrôle Age. Voir [AUDIT-1.6.0.md](AUDIT-1.6.0.md).

### 1.6.1 — sécurité de la chaîne de compilation

Les actions CI sont épinglées par SHA complet (inventaire `scripts/action-pins.json`), le cache Gradle partagé est désactivé et le lockfile Rust versionné est utilisé directement. Un job indépendant `dependency-audit` contrôle les sources et lance RustSec sur le lockfile ; voir `AUDIT-1.6.1.md`. La publication reste verrouillée. Le scan RustSec doit être confirmé dans la CI ; les contrôles statiques ne prouvent pas l'absence de vulnérabilité.

## Prévalidation RC (1.9.1)

La CI exporte les coordonnées Maven sélectionnées (classpaths de compilation racine et app, runtime debug/release), puis interroge OSV depuis le runner. Tout avis ou audit incomplet fait échouer la CI. L’APK debug peut rester disponible pour le diagnostic ; il ne constitue pas une release. Aucune requête OSV depuis l’application. Voir `AUDIT-1.9.1.md` et `docs/VALIDATION-RC.md`.

## Consolidation expérimentale 1.9.2

Les cinq lots d’audit sont réunis avec une correction candidate du classpath Maven (18 versions forcées, garde du graphe et audit OSV obligatoires). Compilation et audit réel à valider ; aucune RC ni diffusion officielle. Voir `AUDIT-1.9.2.md` et `docs/LICENCES-A-VERIFIER.tsv`.

## Inventaire de licences (complément d’audit 1.9.2)
Le job `license-evidence` recueille les textes et déclarations des archives Rust dont le SHA-256 correspond au verrou, et leur présence dans les graphes résolus par cible Android. Il ne valide pas les licences juridiquement et ne démontre pas le lien effectif dans chaque APK. Voir `docs/AUDIT-LICENCES.md`. La publication reste bloquée.

## Migration 1.9.3

Dépôt canonique `aurelien8485838/Pepouze`. Le paquet Android, le nom technique BloquePub.apk et les contrôles de signature, empreinte et version restent inchangés. Les anciennes versions peuvent nécessiter une installation manuelle signée : leur validation stricte de l’ancienne URL peut refuser la nouvelle. Publication verrouillée.

## Récupération VPN 1.9.4
Deux tentatives de reconstruction (1 puis 2 secondes de temporisation), même si la première reconstruction échoue. La fermeture du tunnel peut laisser Android reprendre une connexion non filtrée selon ses réglages ; la protection permanente n’est pas garantie. Recette sur appareil requise.

## Continuité DNS 1.9.5
Une panne prolongée du résolveur ne ferme plus le tunnel. Les refus locaux restent possibles et les requêtes autorisées réessaient selon le circuit borné existant. Une panne TUN réelle conserve la récupération 1.9.4. La reprise physique et les portails captifs doivent être testés.
