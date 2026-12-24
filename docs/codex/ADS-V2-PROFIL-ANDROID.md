# Profil Android Ads V2 — préparation de l'admission privée

Le profil de production actuel reste direct. Le nouveau point d'entrée
`SignedFeedBootstrap.Configuration.scopedAdvertising` permet au prochain
candidat privé de sélectionner explicitement le mandat V2, jamais par un
fichier de configuration distant. Aucun changement de version ou de clé dans
le checkout ordinaire, aucune activation implicite.

## Entrées de l'overlay du futur candidat

Après exécution hors ligne de Pépouz’ Filter Lab prepare-ads-root-review et
prepare-ads-initial-transition, vérifier indépendamment le handoff.json
et son SHA256, son expiration, ainsi que l'inventaire exact android/.
Conserver les empreintes de root DER, scope canonique, delegate DER et
ancien direct DER indépendamment du lot. L'ancien direct doit être
l'ancre 0.9.3 déjà revue (416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10).
Dans la copie de source privée uniquement, configurer :

```java
static final Configuration APPROVED = Configuration.scopedAdvertising(
    new Profile("adaway",
        "https://pepouze-filters.pages.dev/signed-advertising-domains.txt",
        "https://pepouze-filters.pages.dev/signed-advertising-manifest.txt",
        DELEGATE_DER_SHA256),
    ROOT_DER_SHA256, SCOPE_SHA256, PREVIOUS_DIRECT_DER_SHA256);
```

Les quatre constantes ci-dessus sont des chaînes hexadécimales littérales
issues d'une revue indépendante, jamais lues depuis les assets. Les fichiers
publics exacts sont ceux de la remise Pépouz’ Filter Lab. Pas de clé privée dans
l'APK ni de rotation de namespace (signed-filters-v1). Ne pas modifier
l'overlay 0.9.3 existant. Avant de fabriquer un nouveau candidat, étendre
et qualifier le vérificateur de binaire et la recette de signature pour
le nouvel inventaire ; aucun APK ne doit être admis par le vérificateur
G3 direct en contournant ses checks.

## Régressions

AdsDelegationV2Test : vraie configuration de démarrage, signature root
et pins, migration cache direct, rejet d'un pin erroné, redémarrage,
maintien du plancher lors de l'expiration du mandat et maintien du
runtime signé sans admission d'un filtre périmé. Le mandat est authentifié
hors fenêtre uniquement pour lire le magasin ; les gardes temporelles
de la vérification d'un flux (y compris seed, réseau, migration et cache)
restent obligatoires. Pas de retour direct ou V1.

Le test Java local passe en compilation source/target 17 via le module
jdk.compiler de Java 21 (archive ct.sym absente, pas de --release 17
local). La CI du dépôt doit contrôler la vraie compilation Android.
Le test physique de transition reste nécessaire. Le canal public actuel
ne doit pas être basculé avant admission du nouveau candidat compatible.
