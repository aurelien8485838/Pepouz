# Candidat privé consolidé 0.9.3 — 21 décembre 2026

Base exacte b94b45e (CI739, 50768025664), neuf jobs verts. La version installée 0.9.2/code 39 et ses preuves ne sont ni remplacées ni réinterprétées. 0.9.3/code 40 est une dernière candidate de recette proposée pour les correctifs de maintenance avant décision 1.0.0.

## Périmètre
- Identité privée acceptée explicitement dans la préparation isolée, la signature hors CI et la recette physique générique. Les outils de revue historique 0.9.2 restent liés à leurs preuves exactes.
- G3 signé exact (6538 domaines, séquence 3, mêmes pins et ancre), en vue de la future observation G3→G4. Ni source, ni clé de confiance, ni politique de filtrage modifiée.
- CI unique limitée à la branche de développement et à un message exact. Contrôle Maven admis, graphe réel audité, Lint, compilation unsigned et vérification binaire. Rapport distinct de 0.9.2.
- Transfert CMS authentifié AES-256-GCM et RSA-OAEP SHA256, certificat public temporaire épinglé, rétention un jour. Aucun APK clair publié sur GitHub, aucune clé de signature officielle en CI. Clé de transport temporaire conservée hors des sources et à supprimer après réception vérifiée. Le transfert doit ensuite être retiré du workflow.

## Contrôles
6 tests d'isolation/signature locale refusée en CI et 8 tests recette/liaison identité réussis ; YAML valide, Bash -n réussi, test synthétique de chiffrement/déchiffrement identique. Compilation réelle et contrôle du rapport exact à constater. Pas d'APK signé, pas d'admission publique, pas de qualification physique nouvelle.

La signature sur le PC reste indispensable. Les validations opérationnelles (reprise, Wi-Fi/mobile, génération G4, endurance, compatibilité, mise à niveau et consentement Android) ne sont pas déduites de la CI.
