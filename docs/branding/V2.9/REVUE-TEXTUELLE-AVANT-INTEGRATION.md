# Seconde revue textuelle de Pépouz’ — 18 décembre 2026

## Périmètre et corrections effectives

Revue du catalogue français et des littéraux Java précédemment inventoriés, avec contrôle des usages sous-jacents. Base de comparaison : arbre Git indexé b1a2a35a35b34c07708a34409a0ac10598eeea01. La branche locale comporte aussi les corrections d’identité et du sourire réalisées précédemment. Aucun changement de moteur, de permission, de fournisseur, d’identité technique, de signature ou de porte de publication.

- 84 ressources existantes modifiées, quatre ajoutées pour dissocier les commandes et titres de confirmation ainsi que le bouton Exporter le rapport. 312 entrées initiales (311 chaînes et un pluriel à trois variantes), 316 après correction.
- États de protection, libellés, avertissements, réglages, erreurs, délais, diagnostics et confirmation de pause : mise en cohérence avec les textes approuvés, sans retirer les informations utiles aux exceptions, défaillances et VPN permanent.
- Première ouverture et À propos : adoption des textes approuvés avec précision du rôle réseau (filtrage de certaines connexions vers des sites malveillants, y compris depuis les applications), sans promesse de détection ou de désinfection d’applications. Absence de collecte explicitement attribuée à Pépouz’ ; résolution par des tiers expliquée dans Confidentialité, avec conservation du caractère local et volontaire des exports.
- Limites : absence d’anonymat, absence de garantie de blocage global, absence d’antivirus, limites des applications utilisant leur propre DNS. Contact unique et mentions légales conservés ; clarification des droits de réutilisation accordés par les licences tierces.
- Le texte réel du centre de tests est désormais une ressource commune. Le lancement volontaire autorise les requêtes de démonstration DNS (Cloudflare, Google et CleanBrowsing) hors tunnel ; ce diagnostic ne teste pas le trafic des autres applications. Aucun envoi automatique de rapport. Le nombre de requêtes n’est pas limité artificiellement à deux dans la description.
- Indicateur cumulé : il compte les blocages DNS publicitaires/de suivi, hors sécurité, et non les publicités effectivement supprimées. Les requêtes répétées peuvent être comptées. Ne pas remplacer le libellé complet par un nombre isolé avant intégration du nouveau compteur.
- Confirmation d’exclusion d’applications : libellé distinct « Confirmer l’exclusion ». L’éditeur d’exceptions de sécurité peut aussi retirer des exceptions, d’où la question « Modifier les exceptions de sécurité ? » plutôt qu’une autorisation trompeuse pour une suppression. Arrêt durable : titre interrogatif et action « Désactiver ».
- Assistance : préciser le contenu du brouillon de signalement (version app, Android, modèle). Noms d’exports Pépouz sans e final, contrôle de régression existant ; conserver uniquement les anciens identifiants techniques nécessaires.
- Diagnostics : « Non réalisés » pour les tests SKIP ; annulation avant la fin des tests et non avant une prétendue publication. Les statuts machine, schémas, clés et formats de preuve restent inchangés.

## À intégrer avec la refonte consolidée

Le présent lot est éditorial. Ne pas considérer les maquettes comme déjà intégrées :
- Version visible 0.9.0, interface A et palette Céladon, navigation, compteur et détails d’état.
- Sous-titre positif uniquement si les deux protections sont réellement confirmées ; ne jamais écraser les avertissements d’exclusion. Messages de notification distincts, glyphes, contenu d’arrêt volontaire, état de démarrage et indéterminé.
- Bouton de bienvenue « Activer ma protection ! » accompagné du véritable parcours d’autorisation VPN ; jusque-là conserver « C’est parti ! » car le bouton actuel ferme seulement la présentation. Le premier écran ne comporte plus le paragraphe des limites, qui reste présent dans À propos et le consentement VPN.
- Texte d’installation d’une mise à jour seulement après vérification réelle du candidat et confirmation Android. Adapter les confirmations singulier/pluriel au nombre réel lorsque la logique dédiée sera intégrée.
- Les avertissements de version expérimentale et de renouvellement non opérationnel restent exacts pour le code générique. Le préparateur de production les remplace dans sa variante qualifiée ; ne pas anticiper cette opération textuellement.
- Affichage des statuts détaillés des tests suivant les quatre libellés approuvés, sans altérer la distinction entre SKIP, WARN, INFO et FAIL dans les rapports techniques ; tests d’affichage Android, tailles de police, thème sombre, troncatures et lecteur d’écran.

## Vérifications locales

- 114 tests UI réussis, y compris régression textuelle V2.9 et contrôle d’orthographe des noms d’exports.
- Branding, 31 tests CI, 9 tests supply-chain et contrôle des dépendances, 6 tests de vérification APK, 3 tests de préparation privée : réussis.
- XML parseable ; clés initiales et formats de substitution conservés, aucune clé dupliquée ; git diff --check sans erreur.
- 35 tests de politique de confidentialité : 30 réussis, 3 échecs et 2 erreurs préexistants, mêmes noms que sur la base indexée avant corrections : test_manifest, test_security_rules_production_guard_and_shared_generation, test_update_metadata_and_cache_contract, test_exported_test_center_rejected, test_update_channel_and_notification_guard. Aucun relâchement des gardes. Ces divergences devront être résolues avant admission ; ne pas les présenter comme validation complète.
- Aucun javac, AAPT ou Gradle disponible dans cet environnement : compilation Android, instrumentations et rendu sur téléphone non réalisés. Aucun APK produit, installé ou publié. CI669 signé reste inchangé.
