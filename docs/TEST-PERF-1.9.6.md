# Recette comparative 1.9.5 / 1.9.6 — A-006 et A-019

Protocole complémentaire aux recettes TEST-PERF-1.5.3 et TEST-ENDURANCE-1.5.6, sans modification de l'application. Comparer les APK des CI exactes (1.9.5 cdec058, 1.9.6 commit final validé), noter les SHA-256 et certificats. Les APK debug de CI peuvent avoir des certificats différents : ne pas désinstaller sans sauvegarde des réglages et consentement explicite. Ne jamais contourner la vérification de signature. Si comparaison impossible, mesurer la candidate seule.

## Conditions
Même appareil, version Android, réseau, luminosité, réglages d'économie d'énergie, température approximative, liste et exceptions (noter nombre de règles/date), usage comparable. Aucun compte ou donnée personnelle dans les rapports. Exporter chaque rapport avant la campagne suivante. Ne pas désactiver de protection nécessaire. Alterner A/B/B/A si installations compatibles, sinon noter l'ordre et ses biais.

## Campagnes
- Repos : 30 min VPN actif TCP READY, écran éteint dans les mêmes conditions ; répéter au moins trois fois par version. Mesure comparative intégrée avant/arrière-plan selon TEST-PERF-1.5.3.
- Activité : 30 min de charge comparable, écran et navigation contrôlés ; noter le scénario et les anomalies. Répéter trois fois. PSS cible repos <50 Mio, activité <80 Mio ; comparer médianes et maxima échantillonnés, pas des pics absolus.
- Reconstruction : actualiser les listes avec même contenu de référence si possible, mesurer avant/après, noter durée et compteurs. L'échantillonnage endurance ne suffit pas à capturer le pic de reconstruction. Un relevé ADB plus fréquent peut modifier la charge ; documenter sa cadence et ses limites.
- DNS réel : utiliser les quatre commandes Termux de TEST-PERF-1.5.3, domaine autorisé et domaine réellement bloqué, avec consentement. Répéter après cinq minutes sans trafic TCP, puis transitions réseau. Le centre de tests ne traverse pas son propre VPN. Mesurer le surcoût médian par rapport à une référence réseau comparable ; ne pas assimiler le temps total DNS au surcoût. Cible <50 ms. Reprise cible <10 s, chronométrer de l'incident contrôlé au premier succès ; ne pas généraliser à une panne amont durable.
- Batterie : 24 h par version VPN actif et usages comparables, sans charge ni USB ; noter toute exception. Pour estimer le surcoût VPN, campagne inactive distincte seulement si acceptable. Plusieurs paires nécessaires ; cible historique <2 points/24 h, pas de verdict sur une campagne courte.
- Interface : rotation, clair/sombre, export copier/partager/enregistrer, retour arrière pendant génération, absence de partage tardif, répétitions rapides. Noter résultats et blocages.

## Comparaison hors ligne
`python scripts/compare-endurance.py reference.txt candidate.txt comparaison.json`
Le rapport recalcule PSS P50 (médiane conventionnelle, peut différer du percentile nearest-rank historique pour un effectif pair), P95 nearest-rank, maximum échantillonné, CPU/temps écoulé et baisse batterie en points. Code 0 : aucun signal sur les indicateurs enregistrés ; 1 : réserves ; 2 : entrée invalide ou erreur I/O. Jamais un verdict automatique de conformité. Les conditions manuelles restent nécessaires. Comparer des campagnes de même scénario séparément. Aucun transfert réseau. Les résultats synthétiques des tests ne sont pas des mesures Android.

Lot 14 : les métadonnées dupliquées et valeurs impossibles sont refusées. Les points simultanés, décroissances de compteurs au sein d'un tunnel, hausse de batterie sans charge observée et versions identiques entraînent une réserve. Une tolérance de 2 ms tient compte des lectures séparées des horloges ; les fractions éveillées sont bornées à 1. Les réserves ne sont pas des preuves de panne applicative.

## CI616 — observations physiques du 17 décembre 2026

APK fda066163f1112937f846a8adf3c7c8e100d1a5e658ddb49452d9f209410bda0, Android API36 arm64-v8a, versionCode 35, paquet expérimental. Rapport consolidé SHA256 b2ec4a1531695aabf7ac1b7af32efc1a1ed596cbd65e2e40bea4ce85a3c3008b ; fichiers individuels accueil 5b3ec72bbe0da95eab330792317953203e702efe7cfd0b6b0024e008ab5bd5be et masqué 31cf9acdea8df109dcd25cc8ba80bb0d7ca8174154267330adc4b5077129c61b ; égalité JSON intégrale de chaque observation confirmée. Rapports privés.

| Phase déclarée | PSS Kio (5 points) | Médiane Mio | Maximum Mio | Sous objectif |
|---|---|---:|---:|---:|
| Accueil | 98045, 104489, 74488, 74133, 74057 | 72,74 | 102,04 | 3/5 (<80) |
| Masqué, VPN actif | 78638, 77441, 77437, 75067, 75219 | 75,62 | 76,79 | 0/5 (<50) |

CPU affiché 0,0 % aux 10 prélèvements Android, continuité aux instants observés. Niveau batterie 90 % et statut de charge 2 : USB, pas de preuve énergétique. Phases déclarées, pas indépendamment vérifiées. Candidat debug, 10 mesures seulement, pas d'inférence causale ni de comparaison release. La baisse de PSS par rapport aux anciennes mesures de l'écran diagnostic n'établit pas à elle seule un gain du moteur. Les plafonds A18 restent inchangés.

Audit du code : art vectoriel déjà libéré à l'arrêt d'activité, workers DNS expirent au repos, tampons TCP natifs de taille totale 64 Kio, index Ads compact. Aucune réduction arbitraire de ces ressources ni GC forcé ; la répartition des dizaines de Mio non identifiée. Améliorer le collecteur existant sans nouvelle manipulation : extraire uniquement les sept catégories PSS App Summary du même échantillon quand l'en-tête et toutes les valeurs sont non ambigus. Valeur null sinon, pas de confusion RSS/PSS ni attribution au moteur Android/Rust. Tests hors ligne sur sorties simulées ; formats réels supplémentaires à confirmer. Prochaine mesure sur candidat allégé quand disponible, sans répétition systématique du CI616.

## CI658 — observations physiques du 18 décembre 2026

Rapport consolidé SHA256 `5ace5ba1825ff7f615c1e0520db88e634b80a1b09dbc2aab2d873e3ee14b9216`, APK exact CI658 `62cc349c7c313672755aa9cfe03cf7c75f6bb0cac8fd043a80a5567b6b7bddbb`, Android 36 arm64, paquet expérimental, versionCode 35. Deux phases déclarées ; cinq échantillons espacés de 10 s. Min/médiane/max et somme de toutes les catégories PSS vérifiés pour chaque échantillon.

| Phase déclarée | PSS Kio | Médiane Mio | Maximum Mio | Sous objectif |
|---|---|---:|---:|---:|
| Accueil | 97011, 102812, 102888, 102876, 102406 | 100,40 | 100,48 | 0/5 (<80) |
| Masqué, VPN actif | 77864, 76764, 76778, 76782, 76866 | 74,98 | 76,04 | 0/5 (<50) |

Médianes des catégories (Mio, individuellement, pas nécessairement simultanées) : accueil graphique 34,70 / système 40,08 / Java 7,74 / natif 6,66 ; masqué graphique 10,31 / système 40,03 / Java 7,64 / natif 5,71 / autres privés 8,70 / code 1,83 / pile 0,76. CPU affiché 0,4 % aux dix points, continuité du processus aux échantillons, batterie 85 % sous charge (statut 2). Aucune preuve énergétique ni mesure de routage. Comparaison observations CI616 : médiane masqué 75,62 → 74,98 Mio (−0,64 Mio, −0,85 %), accueil 72,74 → 100,40 Mio ; l'accueil CI616 avait plusieurs points au-dessus de 80 Mio. Conditions limitées et non randomisées : pas d'attribution causale. Cibles non atteintes sur le debug. Le poste système est une catégorie Android, pas une mesure de RAM incompressible ; le graphique dépend de l'interface et de l'environnement. Aucun motif probant pour réduire les limites de sockets, caches ou filtres. Prochain relevé prioritaire sur le candidat allégé réel ; aucune nouvelle répétition systématique de ces deux debug.

Rapport fonctionnel CI658 du même jour SHA256 `101d8fff5f5bc08522698324971610db3f329fa2d8dfa1a89c919f4bd07b6386` : 45 PASS/0 FAIL/4 SKIP/1 WARN (ADB)/33 INFO ; deux fournisseurs protecteurs PASS différentiels hors tunnel ; génération Ads 3 authentifiée et active. Un échec de résolution UDP4 passif déclaré (26 UDP4 + 1 UDP6), sans preuve de régression. L'endurance 24 h comparative reste non établie.

## CI664 lean — observations physiques du 18 décembre 2026

Rapport SHA256 `d2586b17e5e77f0d3dc489092ec944e74805c9c1e11d27c74f289c58707e7613`, APK `3af6e42c82eb5c097312fbf2c69b1b030dc945784bbf526db5ed4518c0789d2e`, commit `93425acaacd960f6e9099f59e5725e42a9cfcc65`, package lean, SDK36 arm64. Cinq points/phase, dix secondes. Min/médiane/max et somme de chacune des catégories PSS vérifiées. Accueil 90945/95191/92623/92603/92443 Kio, médiane 90,43 Mio, max 92,96 ; masqué 65195/64235/64223/65087/63724 Kio, médiane 62,73 Mio, max 63,67. Zéro point sous les objectifs actuels 80/50 respectivement. Comparaison ponctuelle avec CI658 : −9,93 % accueil, −16,34 % masqué ; environ −12,25 Mio masqué. CPU Android 1,1–1,2 % contre 0,4 % sur CI658 ; fenêtres et charges non contrôlées, pas de régression causale établie. Batterie 83 % sous charge ; aucune mesure énergétique. La disponibilité du processus lean est attestée aux échantillons, le VPN propriétaire actif reste déclaré.

Catégories masquées médianes (Mio) : Java 4,55 ; natif 29,65 ; système 9,60 ; graphique 10,47 ; autres privés 6,64 ; code 0,92 ; pile 0,89. Les valeurs sont des médianes indépendantes. Les deux derniers points montrent natif 20 712 Kio, système ~20 180 Kio sans baisse équivalente du total : ne pas attribuer arbitrairement 30 Mio au code Rust. Cibles inchangées. Priorité au contrôle fonctionnel lean et à l'endurance sans répéter la mesure courte ; les seuils résiduels restent soumis à arbitrage explicite si aucun gain sûr n'est démontré.
