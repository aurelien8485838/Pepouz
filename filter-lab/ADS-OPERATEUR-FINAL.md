# Passage Ads direct → délégué et cycle opérateur (qualification)

Aucune activation ou publication implicite. Ne jamais déposer la clé racine,
l'ancienne clé Ads directe ou la clé APK dans GitHub, dans un ZIP de recette ou
dans une conversation. Seule la nouvelle clé Ads déléguée peut être placée
dans l'environnement CI autorisé ; le jeton Pages doit être strictement
limité et reste distinct de la clé. Pas de nouvelle dépense.

## Entrées et séquence
1. Maintenir le canal direct actuel pour 0.9.2/0.9.3. La génération G3 expire
   le 1 janvier 2027 ; G4 direct devra être renouvelée dans sa fenêtre prévue
   si la migration n'est pas achevée. **Ne pas préparer un mandat de plancher
   G3 et ensuite publier G4 direct sans refaire ce mandat.** Partir de la
   dernière génération directe effectivement admise; conserver son inventaire
   complet (les cinq fichiers Pages, y compris _headers), les empreintes exactes
   indépendamment vérifiées et le PSL épinglé. Le fichier d'inventaire est JSON
   canonique, trié, séparateurs virgule/deux-points sans espaces, sans LF final.
2. Sur PC hors ligne, utiliser une nouvelle racine RSA chiffrée, une clé Ads
   déléguée différente, et une troisième ancre publique distincte réservée
   à Security (aucun flux Security n'est autorisé par le mandat Ads).
   Le script existant create-ads-signing-key.py permet de créer une clé
   chiffrée locale dans de nouveaux dossiers séparés. Les trois rôles et
   l'ancienne clé directe ne doivent jamais partager le même modulus.
3. `scripts/prepare-ads-root-review.py --help` : signer la politique initiale,
   l'autorisation exacte du corpus et le mandat v2 sur le PC hors ligne,
   uniquement après revue indépendante. Le script produit exclusivement le
   dossier public review/, transition-record.json et root-review.json. Il
   demande une passphrase locale et vérifie chacune des signatures. Durée
   par défaut 80 jours, quatre générations autorisées, maximum 90 jours et
   huit générations. Les empreintes de la politique et du record doivent
   être conservées indépendamment de ce dossier.
4. `scripts/prepare-ads-initial-transition.py --help` : exporter la demande
   exacte de seed (message canonique sans signature) puis faire signer le
   message par la clé **déléguée** localement. Un second appel, avec la
   signature binaire et le SHA256 indépendant de request.json, vérifie le
   seed, construit android/ et hosting/ et next-worker-record.json.
   Le seed ne doit pas être publié à ce stade. Le dossier Android contient
   uniquement les clés publiques, le mandat et le filtre signé, avec épingles
   distinctes pour le root, l'ancien direct et le delegate. La génération
   reste strictement supérieure au plancher accepté.
5. Intégrer le profil v2 réel à un candidat Android privé, avec les pins
   revues séparément et un seed encore frais. Vérifier le transfert du cache
   direct sur smartphone, puis autoriser séparément le changement du canal
   public. Un ancien APK direct ne reconnaît pas le delegate : ne basculer le
   canal existant qu'après la recette et la décision sur la compatibilité des
   anciens clients. Aucun mécanisme ici ne publie la première transition.

## Cycle suivant, une fois le seed réellement hébergé et admis
- `scripts/operate-ads-pages.py initialize` initialise deux SQLite privés
  distincts uniquement après relecture authentifiée du seed hébergé et
  validation du checkpoint indépendant. Dossier neuf hors checkout.
- `status` affiche le checkpoint et le reçu éventuel.
- `stage` vérifie le prédécesseur et le mandat puis prépare une seule remise
  exacte ; clé Ads déléguée uniquement et uniquement si le filtre est dû.
- `publish` sans consentement est une qualification sans jeton. L'option
  `--execute-reviewed-publication` et le reçu exact sont nécessaires pour
  la publication réelle. Le jeton Pages est lu au dernier moment depuis
  CLOUDFLARE_API_TOKEN. Le transport qualifié utilise b3sum. Après une
  tentative ambiguë, le même appel peut uniquement réconcilier la cible
  observée ; il ne fait pas un deuxième POST.

Le stockage local doit être réservé à un seul écrivain (ACL privées Windows
ou permissions POSIX). Ne jamais supprimer ni recréer les SQLite pour
contourner une erreur. Les runners GitHub Actions sont éphémères : pour
l'autonomie PC éteint, il faudra encore un stockage privé durable et un
contrôle anti-restauration indépendant, plus l'environnement de secrets et
la qualification de déploiement. Ce lot ne prétend pas résoudre cette
persistance distante. Un mandat fini exige un renouvellement racine hors
ligne et une nouvelle ancre/qualification Android avant son expiration.
