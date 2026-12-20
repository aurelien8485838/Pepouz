# Candidat privé 0.9.2 — campagne groupée de mise à niveau et compatibilité

Base GitHub : 429b18932fb1dc6e78ed237131b59f7d1543b4a8, CI727 (50644755548) intégralement réussie : neuf jobs requis. Les deux fournisseurs DoH et le routage protecteur ont passé les contrôles de cette campagne. Android Lint/build, quatre ABI et audits sont verts. Les signatures CI sont celles de la recette expérimentale, pas la production officielle.

## Pourquoi ce lot
Le téléphone principal a été installé proprement en 0.9.2. La preuve de mise à niveau 0.9.1 -> 0.9.2 n'existe donc pas. Pas de rétrogradation, de désinstallation ou de remise à zéro sur ce téléphone. La recette complémentaire doit se dérouler sur un deuxième appareil de test qui dispose déjà de la version 0.9.1 exacte, ou un environnement de test dédié préparé explicitement. Les modes d'observation sont regroupés sans modifier le code du moteur ni le candidat signé.

## Procédure locale
Préparer ADB (SDK platform-tools dans PATH), Python 3, le téléphone de test autorisé et la sonde indépendante exacte déjà installée (fr.pepouz.recette, pin du candidat). Disposer de l'APK 0.9.2 signé réellement sur le PC. Les fichiers de rapport vont dans le dossier utilisateur hors checkout ; ne jamais publier ou copier les rapports automatiquement. L'outil ne demande ni clé ni mot de passe.

Depuis un dossier contenant scripts/ :

```powershell
$env:PATH = "$env:LOCALAPPDATA\Android\Sdk\platform-tools;$env:PATH"
$dossier = "$HOME\Pepouz-Signature-APK\Candidat-0.9.2-20261220-125500-989147"
$rapport = "$HOME\Pepouz-Rapports-Final\Mise-a-niveau-092-$((Get-Date).ToString('yyyyMMdd-HHmmss')).json"
py -3 .\scripts\qualify-private-092-device.py --mode upgrade --new-apk "$dossier\Pepouz-0.9.2-candidat-prive.apk" --output "$rapport"
```

Ne pas démarrer l'installation tant que le script n'a pas capturé l'identité de 0.9.1 et ses 12 sondes. Après son invitation explicite, effectuer manuellement l'installation par-dessus (adb install -r de l'APK exact, dans une autre fenêtre), ne pas effacer de données, attendre la reprise sans ouvrir Pépouz ni activer manuellement le VPN, puis répondre au script. Les 12 sondes suivantes exigent un accord distinct. Pour l'observation visuelle finale, ouvrir l'application seulement au moment indiqué et confirmer uniquement ce qui est constaté. Si la protection n'est pas revenue, ne pas déclarer la reprise : arrêt de la recette, diagnostic puis réactivation manuelle si nécessaire.

Le mode `compatibility` accepte un appareil distinct avec 0.9.2 exact déjà installé et activé ; il relève API/ABI, effectue 12 sondes fixes consenties et contrôles visuels déclarés, sans installation. Utiliser un fichier de rapport unique par appareil. Cibler Android 8 (API 26) et versions récentes, diversité constructeur et ARM 32/64 selon matériel disponible. Les builds x86/x86_64 ne démontrent pas la compatibilité physique.

## Interprétation et confidentialité
La mise à niveau vérifie le SHA signé attendu pour 0.9.1/code 38 et 0.9.2/code 39, l'identité du téléphone liée à ADB, l'utilisateur, la conservation de l'UID, de firstInstallTime, de l'inode CE si disponible et l'absence de changement de boot observé. Les identifiants bruts de l'utilisateur, de l'appareil, la valeur du compteur, les réglages, les chemins privés, le dump et l'inode ne sont pas retenus. Les déclarations opérateur ne remplacent pas une inspection des données privées (non effectuée). Pas de revendication de continuité du VPN entre les sondes. Les rapports indiquent les mesures et leurs limites, et gardent les deux autorisations d'admission/publication à false. Si un champ requis n'est pas lisible sur une version Android, l'outil refuse plutôt que d'inventer une preuve. Les sondes vérifient des cas fixes, pas des taux représentatifs.

## Reste à qualifier
- Renouvellement G4 en fenêtre autorisée et actualisation effective dans l'APK exact ; aucune publication de corpus ici.
- Surcoût DNS : baseline instrumentée distincte et appariée (même appareil, amont autorisé, réseau, A/AAAA/cache, répétitions), aucune soustraction entre réseaux ; aucun résultat de baseline actuellement.
- Recette physique multi-appareils et réelle mise à niveau ; endurance 24 h/batterie reportées, pas supprimées.
- Admission finale, distribution et autorisation explicite. La publication CI reste verrouillée.

Tests hors téléphone : 16 groupes unitaires (parsing API ancien/récent, multi-utilisateur, identité, refus de réinstallation, confidentialité, consentement, flux positifs et négatifs). CI complète du nouveau commit à constater ; aucun résultat physique simulé n'est une preuve d'admission.
