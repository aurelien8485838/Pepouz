# Correction orthographique des exports — Pépouz’ 0.9.0
Décision explicite du propriétaire : remplacer « pépouze » par « pépouz » dans les noms de rapports.
Noms proposés : pépouz-rapport-<version>.txt/.json/.csv/.zip/.pepouz.tsv/.comparison.tsv, pépouz-permissions.txt, pépouz-securite-android.txt, pépouz-autotests-cyber.txt ; nom de fichier visible du fournisseur APK : pépouz.apk.
En-tête rapport texte PEPOUZ TEST REPORT v2 ; User-Agent ASCII Pepouz.
Ne pas modifier anciens rapports, identifiants de schéma/format (pepouze.campaign.v1/v2, pepouze.selftest.v1, etc.), signatures, URI, URL GitHub/Cloudflare, identifiants de ressources Android, classe d'application ou paquet.
La vérification APK conserve les deux marqueurs rapport (PEPOUZE et PEPOUZ) pour ne pas affaiblir le refus de code de diagnostic dans le candidat allégé. Le test vérifie les deux.
Tests : 113 tests UI statiques, branding, 6 tests de vérification binaire réussis. Vérification statique des chaînes main/debug/ressources textuelles avec liste fermée des littéraux techniques historiques. Test Java portable mis à jour mais javac absent ; aucune compilation Android locale.
Suite privacy : 3 échecs et 2 erreurs préexistants, mêmes cinq tests sur l'arbre de base b1a2a35a35b34c07708a34409a0ac10598eeea01, à traiter lors de l'intégration consolidée sans assouplir les protections.
Aucun changement des formats de données portables ; anciennes références importables avec le même parseur. CI669 intact, aucun nouveau binaire, aucune publication.
