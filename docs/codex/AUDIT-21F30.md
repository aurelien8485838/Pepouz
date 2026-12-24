# 21f30 — Révocation d’urgence : preuve de faisabilité et procédure proposée

Base expérimentale 21f29 : quatre SHA-256 conformes. Distant stable confirmé : 9e0ab33e49e714443559ada06283daa04d117543 (arbre bd0b87da793575fd884901f8eafb236006b33aba). Archive sans .git : commit local synthétique pour le delta. Aucun push.

## Constat
Une clé compromise peut authentifier une séquence Long.MAX_VALUE. La migration ordinaire de 21f28 ne peut alors progresser ; elle refuse correctement toute séquence inférieure ou égale. La date d’expiration retire la liste de la protection mais ne remet pas à zéro le plancher. Une signature de l’ancienne clé ne constitue plus une autorisation de récupération.

## Procédure proposée (non activée)
1. Arrêter la signature et la distribution avec la clé compromise ; traiter les artefacts et journaux comme preuves. Le retrait du serveur ne révoque pas les listes déjà installées.
2. Qualifier une nouvelle clé sur poste sain, hors hébergement. Préparer une mise à jour de l’application authentifiée par la chaîne de distribution APK indépendante de la clé DNS. Ne jamais accepter une nouvelle clé fournie par le seul endpoint DNS.
3. Dans cette mise à jour, retirer l’ancienne ancre, remplacer l’identifiant de source signé par une nouvelle génération distincte et utiliser un stockage privé séparé. Ne jamais effacer ou remettre à zéro le plancher de la génération courante. Ne pas relire ni réactiver l’ancien stockage. Conserver les preuves selon une politique locale à valider.
4. Initialiser uniquement avec une liste authentifiée et fraîche de la nouvelle génération, vérifier la priorité des exceptions et la génération du cache. En cas d’échec, rendre la protection spécialisée indisponible et conserver le filtrage publicitaire. Afficher l’état réel.
5. Vérifier les scénarios de mise à jour, processus déjà actif, interruption, restauration de sauvegarde, réinstallation, retour à un ancien APK et horloge incorrecte sur Android. Une ancienne application non mise à jour ne reçoit pas de révocation instantanée ; un mécanisme indépendant de révocation et une politique de support restent à concevoir. Ne pas prétendre qu’un changement de génération garantit la récupération si la clé APK est elle-même compromise.

## Preuves
Le test existant SecurityFeedStoreTest passe de 71 à 85 assertions : huit sur le plancher empoisonné, six sur le modèle de génération indépendante. Le modèle accepte une liste signée par la nouvelle clé et liée à la nouvelle source, refuse la signature de l’ancienne clé, un manifeste signé pour l’ancienne source et un rejeu, et préserve octet pour octet l’ancien enregistrement. Ce test n’est pas un raccordement Android ni un mécanisme de révocation opérationnel. La suite historique n’est pas affaiblie. Contrôles branding et supply-chain réussis. Pas de nouvelle clé permanente, réseau, permissions, dépendances ou changement du moteur. Suite générale et build Android non exécutés. Prochain : conception du raccordement de confiance et choix d’hébergement, puis recette. Publication verrouillée.
