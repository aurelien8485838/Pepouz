# Pépouz’ 0.9.2 — campagne finale consolidée

CI728 (50647063083), commit bd86059392b179498ae46a212e0fbaaf66cf34cd : 9 jobs obligatoires passés, 2 ignorés ; tests de recette appareil 16/16, quatre ABI, Android build/Lint, audit de dépendances et recettes VPN. Le candidat signé local exact code 39 reste inchangé. Aucun APK privatif nouveau ni publication.

## Regroupement

Les deux rapports historiques du téléphone principal (recette interrompue au reboot et complément postboot) restent distincts et évalués conjointement par le reviewer existant. Le reviewer de campagne réutilise cette logique, exige le rapport de signature exact et accepte en plus les rapports appareil V2. Il vérifie les identités avant/après, les douze combinaisons par phase, les observations système, la chronologie, les déclarations, les empreintes des fichiers et l'absence de doublon/nonces réutilisés. Il ne prétend pas authentifier les déclarations opérateur ni prouver que deux rapports viennent de deux téléphones distincts. Le collecteur V2 améliore la vérification des boot IDs pendant les sondes et n'exporte pas ces identifiants dans les nouveaux rapports appareil. Il garde explicites les champs non comparables. Les V1 historiques de ce collecteur ne sont pas assimilés à V2.

Depuis le dossier de scripts, sur le PC opérateur seulement (Python 3), sans réseau ni ADB pour la revue :

    py -3 scripts/review-private-092-campaign.py --earlier PREMIER.json --postboot POSTBOOT.json --signing verification.json --output CAMPAGNE.json

Ajouter `--device MISE-A-NIVEAU.json` et/ou `--device COMPATIBILITE.json` lorsque ces rapports V2 réels sont disponibles (32 maximum). Le fichier de sortie doit être nouveau. Les chemins ci-dessus sont des exemples ; utiliser les rapports réellement obtenus, hors dépôt public. L'outil ne change aucun état de téléphone et n'envoie rien. Les nombres de rapports ne sont pas des nombres de téléphones certifiés. Un résultat REVIEW_ONLY n'est pas une admission ; les autorisations sont toujours false.

## Chemin critique

1. Recette appareil distinct avec mise à niveau 0.9.1 → 0.9.2 sans effacer les données ; compatibilité physique API 26 et récente selon matériel disponible. Pas de rétrogradation du téléphone principal.
2. Surcoût DNS : aucune baseline instrumentée appariée n'existe dans les rapports actuels. Ne pas soustraire Wi-Fi/mobile, ni comparer une mesure DNS filtrée à une requête DNS claire ou un fournisseur différent. Une mesure complémentaire doit conserver appareil, réseau, amont DoH, type de requête et état de cache, et comparer plusieurs paires ; pas de désactivation automatique ni de trafic personnel.
3. Qualification du renouvellement réel dans l'APK exact lors de la fenêtre autorisée à partir du 25 décembre. Pas de signature ni publication de filtre dans ce lot.
4. Endurance comparative 24 h reportée par PO, non supprimée. Les observations courtes ne démontrent ni absence de dérive ni consommation.
5. Admission J4 : documentation, canal officiel, preuve de continuité de signature, validation des écarts et autorisation explicite. Le verrou release reste inchangé.

Tests hors téléphone : 10 nouveaux groupes de campagne, 16 de collecte appareil, 3 de revue complémentaire. Aucun nouveau résultat physique, aucun changement Android ; CI exacte du nouveau commit à constater.
