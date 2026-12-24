# J2 — Revue d'admission DNS, 9 décembre 2026

## Preuves techniques
CI 162 (48255205202, b0a20b9c): 13/13, succès.
CI 163 (48256443890, 4d40f8e8): 17/17, succès; Cloudflare 5/5, CleanBrowsing 8/8, routage moteur 4/4 (pannes injectées, secours HTTPS réel, absence de repli standard). Ne constitue pas une recette du tunnel VPN complet ni une mesure représentative de détection.

## Revue documentaire
Cloudflare : https://developers.cloudflare.com/1.1.1.1/infrastructure/network-operators/ (mise à jour 12 octobre 2026) décrit les clients DoH embarqués et le résolveur malware public. https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/ pour les engagements de confidentialité.
CleanBrowsing : https://cleanbrowsing.org/terms (janvier 2025), https://cleanbrowsing.org/privacy, https://cleanbrowsing.org/solutions/app-developers/ et https://cleanbrowsing.org/learn/configure-free-filtering consultés le 9 décembre 2026. Service public sans compte; données DNS agrégées anonymisées selon déclaration du fournisseur, pas de garantie de continuité. Programme partenaire payant avec comptes/API distinct du client DNS public. Gratuité d'une intégration distribuée à grande échelle non confirmée; ne pas assimiler absence d'interdiction explicite à autorisation garantie.
Aucun abonnement ni engagement commercial. Pas de partenariat revendiqué.

## Décision
Maintenir les deux candidats et les verrous de production. Préparer qualification du tunnel sur APK debug uniquement; aucune dépendance au programme partenaire. La revue de politique doit précéder activation publique. Information utilisateur sur les deux opérateurs, transmission des noms DNS et limites de filtrage; pas de promesse de confidentialité absolue. En double panne, ne pas basculer silencieusement vers le profil standard.

## Demande de clarification (non envoyée)
To: support@cleanbrowsing.org
Subject: Free public Security DNS in a free Android application
We develop Pepouz, a free, no-account, no-advertising Android DNS filtering client. Each installation would connect directly to your public Security DoH endpoint as a secondary resolver, with no central proxy, resale, account provisioning, API access or commercial partnership claim. Is this use permitted under your free public resolver terms, including distribution to the general public? Are there usage limits, attribution or other conditions? We are not requesting a paid plan.

## Portes restantes
Politique d'exploitation, recette du tunnel et des transitions de mode, revue de livraison, droits et renouvellement Ads. Ne pas clôturer J2 sur les seules preuves de transport.

## Qualification intégrale — CI 181
Commit e9e315570e952f36048ef92e2d51e12649cd9de6, run 48290159566, job 148259306744 : succès. 20 scénarios DNS et fabrique, 8 requêtes via UID Android indépendant (IPv4/IPv6, UDP/TCP, contrôle légitime et démonstration de blocage), consentement Android normal, établissement et disparition de l'interface TUN après arrêt explicite. Trois marqueurs obligatoires présents. Compilation Android, tests hôtes, audits et quatre ABI réussis. La correction stopNow ferme explicitement le TUN avant stopService. Preuve limitée à l'émulateur et aux cas documentés ; ne vaut pas qualification statistique, physique ni admission commerciale. Les transitions de mode à tunnel constant et la politique d'exploitation restent à qualifier. Les deux fournisseurs restent obligatoires ; aucun verrou de production levé.

## Qualification des transitions — CI 183
Commit 629e316fad50344006a0ae1f99036bdba5495645, run 48308621355, job 148324097608 : succès. 44/44 scénarios : 20 DNS/fabrique, 8 paquets VPN réels, 16 paquets après désactivation puis réactivation de Security. Identifiant réseau Android inchangé aux points de contrôle avant/après chaque transition. Marqueurs FACTORY, PACKETS, LIFECYCLE et TRANSITIONS présents. Audits, quatre ABI, assemblage et lint réussis. Qualification technique des transitions acquise sur émulateur pour les cas documentés ; ne prouve pas une absence absolue de perte de paquets pendant la transition, ni les performances sur appareils physiques. Restent politique d'exploitation, admission Ads et revue de livraison. Aucun déverrouillage de production.

## Revue publique complémentaire — 9 décembre 2026
Cloudflare : documentation opérateurs https://developers.cloudflare.com/1.1.1.1/infrastructure/network-operators/ et conditions https://developers.cloudflare.com/1.1.1.1/terms-of-use/ ; variante malware explicitement documentée. CleanBrowsing : https://cleanbrowsing.org/terms et https://cleanbrowsing.org/privacy couvrent les résolveurs publics gratuits ; https://cleanbrowsing.org/pricing confirme DoH/DoT sur filtres gratuits. L'intégration tierce à grande échelle reste à clarifier. Aucun proxy, revente, compte ou partenariat revendiqué. Conserver POLICY_QUALIFIED et RELEASE_REVIEWED à false jusqu'à résolution documentée. AdAway : déclaration CC BY 3.0 du fichier https://github.com/AdAway/adaway.github.io/blob/master/hosts.txt, distincte de GPL du logiciel Android. Vérifier droits amont et attribution avant diffusion. Ne pas réouvrir les recettes techniques réussies sans changement pertinent.

## Revue corrective J3 — 11 décembre 2026 : périmètre France

Quad9 annonce la cessation de son service de cyberprotection pour les utilisateurs situés en France à compter du 24 novembre 2026 : https://quad9.net/news/blog/au-revoir-france/ (consulté le 11 décembre). Les preuves CI245 et CI261 restent des preuves techniques sur réseau GitHub, non des preuves de disponibilité française. Quad9 est donc non admissible comme secours de production pour la France tant que cette restriction persiste. Ne pas contourner la restriction géographique. Conserver la recette debug exclusivement à titre technique, sans promesse de service local. POLICY_QUALIFIED et RELEASE_REVIEWED restent false.

Cloudflare : documentation opérateurs https://developers.cloudflare.com/1.1.1.1/infrastructure/network-operators/ et conditions https://developers.cloudflare.com/1.1.1.1/terms-of-use/ (consultées le 11 décembre), attribution requise pour les intégrateurs visés ; conserver attribution explicite par prudence. Quad9 : https://docs.quad9.net/services/ et https://quad9.net/privacy/policy/ ne lèvent pas la restriction française.

Décision : conserver Cloudflare candidat principal ; examiner CleanBrowsing et un autre candidat indépendant, disponible en France, gratuit sans compte, filtrant malware/phishing, avec transport authentifié et politique compatible. Exiger une recette depuis un réseau français réel pour chacun, en plus de la qualification CI. Ne pas activer de route non filtrante en cas de double panne. Pas de publication ni de changement des verrous.

## Clarification directe CleanBrowsing — 16 décembre 2026

Réponse du support CleanBrowsing, 16 décembre 2026 à 16:29:52 UTC, objet « Re: Free public Security DNS in a free Android application », à la demande effectivement envoyée le même jour. Le support confirme expressément que Pépouz’ peut utiliser le point d'accès Security gratuit, avec attribution à CleanBrowsing. Il avertit que les utilisateurs d'une configuration gratuite peuvent être soumis à une limitation de débit et demande le nombre actuel d'installations. Aucun quota chiffré, SLA, engagement de capacité ni autorisation de revendre le service n'est établi. La demande décrivait un client Android gratuit, sans compte ni publicité, chaque installation accédant directement au DoH public comme résolveur secondaire, sans proxy central ni revendication de partenariat.

Conséquence : l'autorisation de principe de cet usage gratuit avec attribution est désormais documentée; l'incertitude de capacité à grande échelle subsiste. Conserver l'attribution existante et le traitement de double panne sans bascule silencieuse vers un DNS non filtrant. Ne pas inventer un nombre d'installations, ne pas souscrire de service payant. Réponse au support à la discrétion de l'opérateur. Ce constat ne vaut ni admission technique sur téléphone français, ni approbation de publication; POLICY_QUALIFIED et RELEASE_REVIEWED restent inchangés. Le courriel original est conservé par l'opérateur, aucune adresse personnelle ou référence privée n'est copiée dans le dépôt.
