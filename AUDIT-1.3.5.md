# Audit et intégration expérimentale — Pépouz’ 1.3.5

## Provenance
Base : archive 1.3.4 déjà importée, reconstitution du dernier commit GitHub `b0ed469d60964618be8cbad484dda66f5c35b0e5`. Le clonage direct est impossible ici (résolution DNS). Les changements GitHub des commits de correction CI/Lint ont été réappliqués et les hashes blob des deux workflows, de MainActivity et de app/build.gradle concordaient exactement avec le dernier commit avant les nouvelles modifications. Les autres fichiers proviennent de l'archive précédemment importée; ils n'ont pas tous été comparés octet par octet au dépôt distant.

Référence distante : https://github.com/aurelien8485838/Pepouz/commit/b0ed469d60964618be8cbad484dda66f5c35b0e5
- Android CI `46972609056`: succès; release ignorée volontairement. APK Debug précédent récupéré, 46 713 octets, ZIP dont SHA-256 concorde avec l'API GitHub, absence de .so confirmée.
- TCP experimental `46972608965`: succès hôte et quatre ABI pour le code précédent, pas le nouveau code.
- Cargo.lock récupéré des artifacts `15652959302` et `15655188402`, fichiers identiques. La CI utilise maintenant `--locked` sans régénérer les dépendances.

## Changements
- Nouveau moteur smoltcp multi-sockets (4 par famille) et JNI `MultiTcp`, conservant l'ancien prototype comme référence.
- Nouveau `MultiTcpTransport`: identifiants monotones par instance, association slot/session, réutilisation après fermeture, contrôles d'état, FIN après vidange et réponse, rejet de réponses tardives. JNI limité aux threads propriétaires.
- `TcpVpnWorker`: 2 workers optionnels, files bornées (16 paquets IP et 8 réponses par famille), résolution sur la file d'exécution existante, fermeture à l'arrêt du VPN. En cas d'échec natif, récupération bornée du tunnel existant. Les identifiants sont propres à l'instance; les files de réponse ne traversent pas les générations du VPN.
- `TcpIpPacket`: filtre strict avant JNI (adresses virtuelles, port 53, checksums, tailles); pas de TCP avec fragments IP ou extensions IPv6, ni d'interception d'autres flux TCP. Cette restriction devra être validée sur Android réel, y compris checksum offload éventuel.
- Variante Debug expérimentale via `-PexperimentalTcp=true`, identifiant distinct `.tcp`, libellé explicite, bibliothèques uniquement dans Debug, auto-updates APK désactivées. APK normal et Release conservent le moteur UDP et ne doivent pas contenir de code natif. Le job release reste verrouillé.
- CI: tests Java, tests Rust multi-sockets, test JNI réel brut (16 échanges DNS prévus), compilation de quatre ABI, flags NDK d'alignement 16 Kio, contrôle PT_LOAD, zipalign, signature debug et contenu ELF de l'APK. Aucun de ces nouveaux tests natifs/Android n'a été exécuté ici.
- Rapport Lint réel du commit précédent (artifact 15654983787): 0 erreur, 5 avertissements : OldTargetApi (1), DataExtractionRules (1), SetTextI18n (3). Règles d'extraction de données excluant sauvegardes/transferts et ressources de chaînes ajoutées pour traiter 4 avertissements; résultat à confirmer par CI. SDK cible 35 maintenu volontairement pour isoler l'intégration TCP; mise à jour API à planifier en phase compatibilité.

## Risques et limites
- Moteur TCP non validé, pas prêt pour la diffusion. Pipelining DNS limité, pas de réassemblage des fragments IP, timers et récupération à tester sur réseau réel, retransmissions, FIN/RST et exhaustion des slots à vérifier. Pas de garantie de réponse après saturation, perte ou panne DNS.
- L'intégration utilise un polling de 20 ms quand actif et 250 ms quand inactif; impact batterie non mesuré, optimisation vers réveil événementiel prévue en 1.5.0.
- 4+4 buffers RX/TX de 4 Kio par socket = 64 Kio de buffers natifs TCP; files IP natives 2*2*16*1500 = 96 000 octets maximum de données, files Java 2*16*1500 = 48 000 octets, hors copies, en-têtes, réponses DNS, runtime, cache et autres objets. Limites de files de réponses et messages : jusqu'à 65535 octets par réponse; surcoût à mesurer, pas de chiffre de RAM certifié.
- Aucun APK 1.3.5 construit ici: Rust/Cargo/Gradle/SDK/NDK absents. Seuls Java autonome, compilation des déclarations/test JNI sans chargement, tests de vérification CI et parsing YAML/XML sont réalisés localement. CI et tests sur appareil sont obligatoires.
- Ne pas publier de tag/release ni modifier le verrou de publication. Les APK debug ne sont pas signés avec une clé officielle. Ne pas diffuser.
- Aucun audit exhaustif de smoltcp, jni, dépendances transitives et licences de redistribution n'a été effectué. Avant diffusion, inventaire SBOM/licences et revue des vulnérabilités requis.
