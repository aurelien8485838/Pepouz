# Pépouz’ 0.9.4 — qualification privée du profil Ads V2 (21 décembre 2026)

Base Android f7bc0c4986a0050ff3006e698f363d0e34a21e88, CI745 :
compilation Android et quatre ABI, contrôles hôte/dépendances et recette DoH
réussis (publication et build privé ignorés par conception).
Pépouz’ Filter Lab b3a77d8dc1b3e0bb3e0b86053e2220d6cf63035d, CI80 Linux/Windows verte.

## Préparation et admission en une chaîne

Le candidat prévu porte l'identité de production fr.pepouz.app, version
0.9.4/code 41. Cette version ne peut être construite à l'aide de l'ancien
profil G3. L'overlay précédent (0.9.3/code 40) reste inchangé.

1. Produire sur le PC les véritables clés et le mandat hors ligne avec
   les scripts Pépouz’ Filter Lab déjà qualifiés. Maintenir le canal direct jusqu'à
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

## Recette distincte du premier renouvellement automatique réel

Le script `scripts/qualify-ads-renewal-device.py` est indépendant de la recette
DNS/latence. Il ne lance aucune actualisation, ne redémarre pas l'application,
ne manipule ni l'écran ni le VPN et n'installe rien. Il utilise adb du SDK
indiqué, exige le candidat 0.9.4 exact et recontrôle APK non signé, signature,
rapport, payload, ancrages et handoff. Le téléphone doit être physique.

1. Avant le premier renouvellement automatique suivant le seed, ouvrir
   manuellement Réglages > Mises à jour de Pépouz’ et rendre visible la ligne
   « Filtre publicitaire vérifié (génération …) ». Exécuter le mode
   `baseline` avec les cinq chemins de la recette privée, le pin unsigned,
   le handoff + pin et `--output AVANT.json`. Le script doit constater la
   génération du seed, une instance propriétaire du VPN aux deux observations,
   et produire le SHA256 de cette baseline. Conserver ce pin séparément.
2. N'actionner aucune actualisation manuelle, ne pas réinstaller ni redémarrer
   le téléphone pendant l'intervalle. Le worker devra héberger **la génération
   suivante** (pas seulement la première publication du seed). Conserver le
   manifeste de renouvellement exact et son SHA256 tiré de la remise publique
   authentifiée et relue par le worker.
3. Lorsque le téléphone affiche la nouvelle génération, ouvrir les mêmes
   Réglages et exécuter `after` avec les mêmes arguments et un nouveau rapport,
   plus `--baseline AVANT.json --baseline-sha256 PIN_AVANT
   --successor-manifest MANIFESTE --successor-sha256 PIN_MANIFESTE`.
   Le successeur doit avancer exactement d'une génération, étendre l'échéance
   et être signé par le delegate pour le même corpus dans le mandat racine.
   La recette doit être menée pendant la validité résiduelle du seed, afin que
   le contrôle binaire et les signatures restent frais. Le téléphone et le
   démarrage doivent être identiques, l'uptime croissant. Le libellé
   « Dernière vérification publicitaire réussie » doit être visible avec la
   génération active (MainActivity confirme sa liaison à la séquence réelle).
4. Le statut `REPORTED_AUTOMATIC_ADS_SUCCESSOR_OBSERVED` est uniquement une
   preuve de recette déclarative et observée : contrôles locaux, signature du
   successeur, lecture unique d'une ligne native Pépouz et observations VPN
   aux bornes. Il ne constitue pas une preuve de surveillance continue ni
   une autorisation de publication. L'absence d'action manuelle est déclarée
   par l'opérateur. Le readback public authentifié du worker reste distinct.

Exemple de commande générique (substituer les chemins et empreintes) :

```text
python scripts/qualify-ads-renewal-device.py baseline --unsigned-apk U.apk --signed-apk S.apk --verification verification.json --sdk SDK --psl PSL --expected-unsigned-sha256 PIN_U --scoped-handoff HANDOFF/handoff.json --scoped-handoff-sha256 PIN_H --output AVANT.json
```

La commande de lecture de l'arbre d'accessibilité est strictement
`adb shell uiautomator dump /dev/tty` : aucun dump sauvegardé sur le téléphone.
Sur les versions Android qui ne permettent pas cette sortie, la recette
échoue sans contournement. L'écran doit être en français. Aucune hiérarchie
brute, texte étranger ou numéro de série brut ne figure dans les rapports ;
seuls la séquence, la présence du contrôle réussi et les preuves minimales
sont retenus. Pas de preuve physique encore réalisée.
