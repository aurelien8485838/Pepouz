# Correctif de qualification du lot performances — CI653

Base distante 0dc287989e06dcf5c7df5637d724932b178586fb, CI653 (50169470052), job android-build 154715706162. Tests hôte, licence, audit dépendances et quatre builds Rust natifs réussis. L'assemblage s'arrête pendant `scripts/test-experimental-feed.sh` : le double Android de `Context` ne déclare pas `getApplicationContext()` utilisé par le nouveau nettoyage asynchrone d'Updates. Ce n'est pas une erreur compilateur de l'API Android réelle ; cette CI n'a cependant pas atteint l'assemblage/Lint.

Correctif : compléter le double de test, compter les demandes de contexte et tester la coalescence avec le moniteur de nettoyage retenu, la suppression d'un fichier partiel, la fin du thread et la possibilité d'une nouvelle demande. Aucun changement de code de production, de version, de seuil ou de verrou. Aucun contrôle supprimé.

Exécution locale complète `scripts/test-experimental-feed.sh` : sortie 0, 57 assertions UpdateHandoff (6 nouvelles), suites signature, pré-démarrage, renouvellement, boot et stockage réussies. Environnement JVM 21 ciblant Java 17 (shim local, pas de ct.sym), nouvelle CI stricte requise. Aucun résultat Android physique nouveau.

Chemin critique : attendre le candidat compilé, G3 signée par l'opérateur (qualification autorisée uniquement), mesures comparatives/endurance et revue J4. Ne pas répéter les preuves H4 déjà acquises ni laisser un APK non qualifié remplacer l'actuel.
