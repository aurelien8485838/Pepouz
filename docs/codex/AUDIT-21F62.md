# Audit 21f62 — 7 décembre 2026

Base : ZIP 21f61, dépôt Git synthétique local 434d584. Aucun SHA distant vérifié dans ce tour (résolution github.com sans résultat). Pas de changement versionName/versionCode, permissions, dépendances ou branding.

## Correctifs
- Trois fichiers indépendants pour préférences de protection et exceptions de sécurité ; enveloppe d’intégrité, publication atomique, encodage Base64 UTF-8 segmenté. Migration préserve la valeur précédente avant retrait du fallback. Limites : migration au prochain enregistrement, durabilité en cas de coupure électrique non démontrée, SHA-256 non authentifiant, nettoyage des temporaires de toutes les préférences sensibles après crash non démontré.
- Les tests historiques utilisent les commandes réelles plutôt que modifier directement les anciennes préférences mises en cache. Tests de défaillance : répertoire de stockage absent, échec du retrait de préférence, interruption après retrait, conservation du contenu précédent. Les nombres d’assertions peuvent différer car les lectures de préférences sont désormais mises en cache ; pas de comparaison brute de couverture.
- DnsVpn RELOAD : reconstruction avec budget de reprise, en repassant par applyChoice et ses gardes ; aucun test TUN physique, pas de garantie de continuité entre fermeture et établissement.

## Preuves
- scripts/test-experimental-feed.sh : code 0, 1 465 assertions au total ; doubles Android et réseau synthétique. Le seul changement de production postérieur à cette exécution concerne DnsVpn, non compilé par cette suite.
- Tests ciblés finaux : AppExclusionFile 27, ProtectionPreferenceFile 22, TunnelRecovery 108, AppExclusionStore 18.
- UI 105, confidentialité expérimentale 54, CI statique 14, chaîne 9, branding 29 : code 0. Le contrôle stable et ses deux échecs historiques n’ont pas été retestés.
- scripts/test.sh : journal jusqu’à AdvertisingCounterTest, mais aucun code final capturé, commande interrompue par limite de durée ; ne pas certifier la suite générale.
- Gradle/Cargo/ADB non disponibles ; aucun build Android ou APK, aucune recette physique. Aucun push, publication ou secret.

## Décision
J1 non clos. Matrice 112 entrées conservée, enrichie de preuves ciblées. Audit individuel complet non achevé. Voir porte de clôture.
