# Audit 21f56 — qualification mesurable H4/H5

6 décembre 2026 — jalon 1 sur 4, chantier 3/5. Base 21f55 : huit empreintes SHA-256 conformes ; dépôt local synthétique (HEAD `52aeae1f10fa702a649496d60ea91533b43170a2`), aucune prétention de filiation distante. Le commit distant stable `9e0ab33e49e714443559ada06283daa04d117543` est inchangé (comparaison GitHub en lecture seule). Pas de nouvelle CI distante, ni lecture de logs/artefacts de la CI historique pour ce lot ; aucun push. Version 1.9.6/35, package expérimental, branding, permissions et dépendances inchangés.

## H5 : première mesure descriptive d'un corpus réellement disponible

L'évaluateur Java hôte accepte désormais `--inventory` pour inventorier un corpus d'une source unique, sans le présenter comme une vérité terrain et sans inventer une classe bénigne. Il réutilise exactement les cinq indices de `DomainHeuristics`, sans ajouter de verdict. Entrée ASCII, unicité normalisée, taille et nombre de lignes bornés, refus des entrées invalides ; sortie strictement agrégée, aucune restitution des domaines. Le mode binaire historique et ses contrôles sont conservés. Ne jamais utiliser un historique privé de navigation comme corpus.

Commande exécutée :

```bash
bash scripts/evaluate-domain-heuristics.sh --inventory app/src/main/assets/experimental-domains.txt
```

Snapshot CERT Polska expérimental déjà présent dans 21f55, identifiant `cert-polska-test`, séquence 1, SHA-256 `22f1591020337c6521a42d1323bf185d96c47a1d7cb9e7d095b716f8c444891e`, 2 693 344 octets. La liste n'a pas été téléchargée, modifiée, re-signée ou promue. Son plafond et l'alerte PSL locale restent ouverts ; expiration 13/12/2026. Résultat exact : [inventaire agrégé](H5-INVENTAIRE-21F56.tsv).

- 127 749 domaines analysés ; 119 980 sans aucun des cinq indices ; 7 769 avec au moins un indice (6,08 %).
- Cette faible couverture descriptive montre que les indices seuls ne doivent pas remplacer la réputation, les suffixes et les alias. Elle ne mesure pas la détection de menaces inconnues, la sensibilité, le taux de faux positifs ni la précision sur un corpus indépendant. Les domaines sont signalés par une source, pas vérifiés individuellement ; les sous-domaines apparentés et les biais de collecte peuvent influencer les proportions.
- Aucun seuil choisi, aucune imitation de marque déduite d'un label ACE, aucune transmission des domaines, aucun raccordement à la résolution active. Un corpus indépendant de domaines malveillants et légitimes, avec séparation des familles de domaines et revue des biais, reste nécessaire avant toute décision de blocage. Ne pas surinterpréter un indicateur ni élargir automatiquement le blocage.

## H4 : qualification DNS individuelle

`Net.probeEndpoint` permet au nouvel outil hôte de tester un seul endpoint fixe sans que le secours du profil masque son indisponibilité. Même transport HTTPS, même budget coopératif et contrôle d'enveloppe DNS que la résolution ; aucune URL fournie par l'utilisateur, aucun repli sur un autre fournisseur. `Net.resolve` continue d'utiliser exclusivement STANDARD. Le rapport hôte distingue profil, endpoint primaire/secondaire, nom public de test, type A/AAAA, durée de tentative, code RCODE bas, bit TC, nombres de réponses et d'enregistrements d'adresse nulle/non nulle et CNAME. Les données d'adresse et les réponses brutes ne sont jamais affichées. Ce sont des comptes de RR dans la section réponse, pas une preuve d'autorisation, de blocage ou de validation DNSSEC ; pas de décodage des EDE/RCODE étendus ni de vérification sémantique complète de tous les types. Les longueurs invalides A/AAAA sont rejetées dans ce rapport.

Commande exécutée (action hôte explicite, jamais planifiée par Android) :

```bash
bash scripts/probe-dns-providers.sh --consent-public-tests
```

4 endpoints x 3 noms publics (`example.com`, test malware Cloudflare, page de test DNS4EU) x A/AAAA = 24 essais. Les trois noms sont fixes et ne proviennent d'aucune donnée de navigation. Le script ne contacte pas les domaines eux-mêmes et n'exécute aucun contenu ; il tente seulement des requêtes DNS HTTPS. Résultat : **24 `UnknownHostException`**, code de sortie 1, [journal agrégé](H4-PROBE-21F56.tsv). Les noms d'hôte des résolveurs ne sont pas résolus dans cet environnement. Aucun résultat de trafic TLS, de classification, de disponibilité ou de performance des fournisseurs ; les durées d'erreur ne sont pas des latences DNS. Ne pas interpréter ce constat comme une panne générale. Les candidats Cloudflare anti-malware / DNS4EU Protective et leur ordre restent provisoires ; aucun changement du circuit actif.

Références publiques consultées le 6 décembre 2026 :
- Cloudflare, documentation 1.1.1.1/Families et domaine de test : https://developers.cloudflare.com/1.1.1.1/setup/ ; https://developers.cloudflare.com/1.1.1.1/ip-addresses/ ; https://developers.cloudflare.com/cloudflare-one/traffic-controls/dns-policies/test-dns-filtering/ (ce dernier concerne Cloudflare One, pas une preuve de comportement Families).
- DNS4EU, profil Protective et endpoint : https://joindns4.eu/for-public ; page de test https://test.joindns4.eu/ (test de service, pas nécessairement domaine de blocage) ; https://joindns4.eu/legal-information-and-compliance (les politiques de blocage réglementaire doivent être prises en compte).

Qualification restante : disponibilité France et marchés visés, traitement de données et conditions d'utilisation, politiques du fournisseur/erreurs et latence, cas de blocage réglementaire, faux positifs et mécanisme de recours, compatibilité des exceptions et désactivation de cyberprotection. Une exception locale ne peut pas annuler un blocage imposé par un tiers ; pas de repli silencieux vers STANDARD. Avant activation, démontrer l'isolation du cache, de l'état de santé et des générations pour les profils effectivement choisis. Si aucune politique compatible n'est démontrée, soumettre au PO un arbitrage sur H4 ; ne pas activer sur la seule foi de tests injectés.

## Validations effectivement exécutées

- OpenJDK 21.0.12.1, suite `scripts/test.sh` code 0 : 69 groupes Java, 49 assertions de qualification DNS (endpoints fixes, aucune tentative de secours, refus d'enveloppes et données invalides, compteurs de réponse et liste fermée de noms), 93 assertions de l'évaluateur H5 (+11), 40 024 assertions lexicales existantes, 72 profils DNS historiques. 60 nouvelles assertions ciblées. Les tests injectés ne remplacent pas la qualification externe.
- Suite `scripts/test-experimental-feed.sh` finale code 0, après une première exécution interrompue par le délai du lanceur : bootstrap historique 38, signé 86, renouvellement 62, commandes 82, maintenance 136, cold maintenance 15, migration 11, 8 × 101 combinaisons load/refresh, 3 × 8 persistance, compteur local 17, boot 88, handoff 51, stockage rapports 68. Le journal conserve la première sortie incomplète.
- Confidentialité expérimentale 54 (+1 : interdiction d'utiliser le probe/H5 dans le chemin Android), UI/UX 103, CI statique 14, chaîne 9, politique 27 références d'action/6 épinglées/44 packages ; branding 29 ressources et 47 XML. Aucun changement de branding/permissions.
- Aucun SDK Android/NDK, Gradle, ADB, Cargo/Rust disponible via PATH ; aucune compilation Android, CI expérimentale distante, APK ni recette physique. Pas de preuve de gains en CPU/RAM/batterie/latence.

## Décision de poursuite

Matrice P59/M37/E9/V7 inchangée. Le chantier 3/5 a désormais un inventaire réel et un outil de qualification réseau reproductible ; H4/H5 restent non activés et non qualifiés. Chantier 2/5 H1 : infrastructure, clés, corpus, droits/PSL et renouvellement opérationnel restent ouverts. Chantier 1/5 UI traité au niveau source, qualification Android obligatoire. Afin d'éviter une succession de lots bloqués par des données externes indisponibles, avancer le chantier 4/5 (rapports consentis : capture/consentement, révocation robuste, transport et rétention) puis contre-audit J1 ; isoler les prérequis réels ou arbitrages PO plutôt que déclarer J1 clos. Aucun cinquième jalon ; pas de publication.
