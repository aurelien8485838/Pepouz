# 21f59 — Exclusions applicatives : écriture contrôlée et état effectif
Jalon 1/4, chantier 5/5, ouvert. Base 21f58 : arbre Git fe154a4a5d2626d4132fa472fd40bf525158d71f, commit local synthétique 5dc7c875abe21fcf7170a397c5ea7fec55b57e3e. Les 30 empreintes du transfert correspondent. Distant non vérifié (résolution github.com impossible dans le conteneur). Aucun push.

## Delta
Confirmation des ajouts conservée, instantané initial utilisé pour rejeter les écritures obsolètes. AppExclusionStore publie seulement les écritures confirmées, fournit une vue immuable commune au VPN/UI/diagnostic et tente de restaurer la valeur précédente après échec. Écriture hors thread UI, exclusion mutuelle des écritures UI, rechargement demandé uniquement après succès. Ensemble des exclusions acceptées par Builder publié après establish ; divergence affichée sur la page Protection, sans journal ni transmission.

## Preuves
- JVM ciblée : AppExclusionStoreTest 18 assertions, AuditAppExclusionTest 16 assertions, exit 0.
- UI 105, confidentialité 54, CI statique 14, chaîne statique 9 : succès ; branding 29 ressources verrouillées.
- JVM générale : timeout 12 secondes, exit 124 ; campagne partielle, pas de validation globale.
- SDK/Gradle/ADB/Cargo absents du PATH ; compilation Android, recette, signature, CI distante non exécutées.

## Limites et clôture
Le stockage SharedPreferences peut rester incertain sur disque si la restauration échoue ; l'instantané confirmé protège les lecteurs du processus courant seulement. Redémarrage après double échec disque, rotation/navigation pendant sauvegarde, rechargement VPN et effet sur paquets réels restent à tester. Le rechargement ferme puis reconstruit le tunnel : pas de preuve de continuité sans fuite. L'avertissement de divergence reste visible pour une application absente ou non acceptée. Aucun reclassement des 112 exigences. Prochain : traiter les échecs persistants et le cycle de vie, puis autres écarts locaux et arbitrage groupé H1/H4/H5, rapports et canal APK. Pas de changement du périmètre ni activation non qualifiée.
