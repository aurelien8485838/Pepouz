# Pépouz’ 0.9.4 — qualification privée du profil Ads V2 (21 décembre 2026)

Base Android f7bc0c4986a0050ff3006e698f363d0e34a21e88, CI745 :
compilation Android et quatre ABI, contrôles hôte/dépendances et recette DoH
réussis (publication et build privé ignorés par conception).
Filter Lab b3a77d8dc1b3e0bb3e0b86053e2220d6cf63035d, CI80 Linux/Windows verte.

## Préparation et admission en une chaîne

Le candidat prévu porte l'identité de production fr.bloquepub.app, version
0.9.4/code 41. Cette version ne peut être construite à l'aide de l'ancien
profil G3. L'overlay précédent (0.9.3/code 40) reste inchangé.

1. Produire sur le PC les véritables clés et le mandat hors ligne avec
   les scripts Filter Lab déjà qualifiés. Maintenir le canal direct jusqu'à
   admission du nouveau candidat. Ne pas publier le seed délégué avant
   qualification du téléphone. Conserver indépendamment le SHA256 du
   handoff.json exact produit par prepare-ads-initial-transition.
2. Préparer une copie jetable du checkout Android sans .git, avec les
   bibliothèques natives vérifiées pour les quatre ABI et RUST-NOTICES.txt.
   Depuis le checkout, utiliser :
   ```
   python scripts/prepare-private-production.py --source COPIE --psl PSL --scoped-dir HANDOFF --scoped-handoff-sha256 PIN --consent-private-candidate --candidate-version 0.9.4
   ```
   HANDOFF contient handoff.json et android/ (exactement huit fichiers publics).
   Le script contrôle les empreintes, les signatures RSA racine et déléguée,
   trois modulus distincts dont l'ancre directe officielle, la fenêtre et
   les séquences du mandat, le corpus et PSL, le lien des attributions au
   corpus, et injecte le profil V2 à quatre pins dans la copie seulement.
   Il retire les assets expérimentaux et les workflows et ne signe rien.
3. Construire via la chaîne Gradle privée existante avec
   -PpepouzPrivateProduction=true et les vérifications Maven admises.
   Avant de transférer l'APK, relever l'empreinte SHA256 indépendante et
   appliquer inspect_unsigned(..., scoped=(handoff.json, PIN)) de
   verify-final-apk.py. Les mêmes contrôles de package, surface, ABI
   et alignement demeurent ; le contrôle DEX exige la présence des quatre
   pins, sans prétendre prouver le flot d'exécution par ce seul contrôle.
4. Signer localement par sign-private-production.py avec les arguments
   habituels, --candidate-version 0.9.4 --scoped-handoff HANDOFF/handoff.json
   --scoped-handoff-sha256 PIN. Le contrôle V2 doit réussir avant la
   demande de mot de passe et après signature. Le rapport lie également
   l'empreinte du handoff, et l'identité du payload reste inchangée.
   Conserver l'APK non signé et le rapport pour la recette.
5. Pour la recette physique, qualifier le candidat avec
   qualify-private-candidate.py et les mêmes deux arguments de handoff,
   --candidate-version 0.9.4 et les trois fichiers habituels (APK non signé,
   signé, verification.json). La recette ne publie ni ne modifie le VPN.
   Tester séparément la migration du cache réel et la première activation
   hébergée avec preuve de nouvelle génération acceptée sur smartphone.
   La recette DNS seule ne prouve pas une mise à jour distante.

Les tests intégrés utilisent de véritables signatures RSA synthétiques
et l'ancre publique directe officielle, sans aucune clé de production
privée. Ils vérifient le refus des mutations des assets, du mandat, des
signatures et pins, une mauvaise PSL, l'expiration, le refus du profil
direct en 0.9.4 et l'inventaire APK V2. Aucun APK 0.9.4 réel n'a été produit.
Pas de modification graphique, de clé ni de publication ; pas de déploiement
automatique sur main. Le paquet de transfert chiffré du prochain candidat
devra inclure scoped-ads-handoff.py et les dépendances existantes de
verify-filter-bundle.py et export-j3-static-hosting.py, ainsi que handoff.json
et son pin indépendant. Ne pas réutiliser les anciens kits 0.9.3.
