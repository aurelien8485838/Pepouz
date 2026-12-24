# 21f32 — Protocole de qualification de l’hébergement

Base expérimentale 21f31 : quatre SHA-256 conformes, archive extraite et commit local synthétique a06aa937fe996543ce894f1d4fe3ead2b47082aa. Distant stable confirmé en lecture seule : 9e0ab33e49e714443559ada06283daa04d117543 / bd0b87da793575fd884901f8eafb236006b33aba. Aucun push.

## Outil de recette
`python3 scripts/probe-security-host.py --allow-network --manifest-url URL_MANIFESTE --feed-url URL_LISTE --public-key CLE_PUBLIQUE.pem --public-key-sha256 EMPREINTE_APPROUVEE --source FOURNISSEUR --floor DERNIERE_SEQUENCE`

Exécution manuelle sur poste de qualification, seulement avec les deux URL approuvées, clé publique et empreinte obtenues indépendamment du serveur. Aucun secret privé. HTTPS avec validation TLS standard, sans redirections, URL sans paramètres ni identifiants, HTTP 200, Age absent ou zéro, Cache-Control no-store obligatoire pour la recette, encodage identité, tailles maximales 2048 et 4194304 octets. Vérification du couple par le vérificateur existant (signature, empreinte, séquence et expiration). Aucun fichier publié ; fichiers temporaires supprimés. Les limites réseau sont un délai socket de 7 s et un budget coopératif de lecture de 30 s par corps ; pas de garantie de durée totale stricte (DNS, TLS et en-têtes compris). L’outil ne remplace pas le transport Android ni la qualification des domaines. Ne jamais le lancer sur les URL de la liste de menaces.

## Recette réelle restant à effectuer
1. Vérifier conditions contractuelles, coût, capacité, disponibilité, durée de conservation des journaux, accès opérateurs, absence de clé privée sur serveur.
2. Publier exclusivement un couple expérimental signé ; vérifier depuis deux réseaux indépendants avec l’outil et la clé approuvée. Contrôler TLS, octets exacts et en-têtes ; répéter après renouvellement.
3. En environnement de recette isolé, simuler redirection, cache, paire incohérente, expiration, interruption, restauration de l’ancienne paire et indisponibilité. Vérifier maintien de la dernière liste valide jusqu’à expiration et maintien du filtre publicitaire après expiration.
4. Vérifier sur Android réel, consentement, absence de journaux de navigation et comportement réseau. Archiver uniquement les résultats agrégés et empreintes. Approbation explicite du prestataire et de la politique de confiance avant raccordement.

## Preuves et limites
12 tests unittest du nouveau probe avec transport simulé, dont délégation simulée au vérificateur ; test cryptographique existant indépendant (2 acceptations et 13 rejets) réussi. Branding (29 ressources verrouillées, 47 XML), supply-chain (27 références) réussis. Aucun serveur contacté, TLS réel non testé, aucune sélection d’hébergeur, aucun changement Android, permission, dépendance ou clé. Pas de suite générale ni build Android. Prochain : activation/désactivation indépendante, avant raccordement réseau. Publication verrouillée.
