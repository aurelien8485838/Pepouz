# Recette physique privée — CI669 signé, 18 décembre 2026

Le rapport de signature transmis par le PO (JSON dans la conversation, fichier
original non reçu) indique 2.0.0/code 36, 2387203 octets, paquet stable
fr.bloquepub.app, SHA256 signé
a72622c85f3c072e310d284a79d8ac08b7f33bab59d6343e71a1212bea3782e1,
certificat officiel
86e64eee08e3ba5995f2f0fe715cf6c5fd93129e7f12916c12af080dd581e0ed,
source unsigned
05afcb8046fe50a90e3308d6b8d2f63415c15ad093f3a3f9ee19018c7f8f2d1e,
payload inchangé, contrôle binaire déclaré réussi. Clé privée jamais reçue.
Filtres G3 : corps 89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c,
6538 domaines, expiration 1 janvier 2027 08:20 Paris.

Rapport DNS communiqué dans le chat : 24/24 réponses attendues sur Wi-Fi et
mobile déclarés, IPv4/IPv6, TCP/UDP, domaine bénin, domaine de test Security et
domaine Ads G3. Médiane totale 43,1975 ms Wi-Fi, 22,998 ms mobile ; maximum
68,009 et 56,990 ms. Sonde indépendante construite localement, empreinte
3515c846851cc28b2ab2cdfdc9faa3680175f9df7b8c070db5dfb0fb8a7b573e.
APK installé vérifié, VPN actif pour sonde déclaré par son contrôle transport,
propriétaire exact non établi indépendamment au moment de ce test.
Ne pas convertir ces résultats en preuve générale ni surcoût DNS.

Rapport physique de reprise reçu en fichier
Reprise-Performances-20261218-152837-702512.json (SHA256 a481510742fb4cd4b0edc72bb2aa79776b216cc0fa35d2a459fff29608e7f9e9) : Android 36, PSS avant-plan
90817/89520/89504/89160/89197 Kio, arrière-plan
64178/63279/63017/62665/62638 Kio, médianes 87,406/61,540 Mio,
sous les seuils PO 100/75. PID stable aux échantillons de chaque phase.
CPU 7,8% identique aux dix lectures (fenêtres Android possiblement communes,
pas une moyenne d'endurance). Un VPN observé, propriétaire indéterminé.
Activité/arrière-plan déclarés, objectifs long terme 80/50 non atteints.

## Prochain contrôle indépendant

Nouveau script qualify-private-vpn-owner.py : source AOSP VpnManagerService
dump du user courant, Vpn.dump paquet/type/transport, croisé avec un unique
VPN dans connectivity networks. Refus des historiques, incohérences et
ambiguïtés. Pas de capture ni diffusion du dump (il peut contenir des
informations privées), du UID ni du numéro de série. Un type 1 identifie le
VpnService connecté ou en connexion selon AOSP ; réseau VPN actuel observé
séparément. C'est une observation système ponctuelle, pas une preuve de
routage pour tous les UID ni une attribution rétroactive des 24 requêtes.
Sondage avant/après redémarrage manuel facultatif, sans commande de
redémarrage, sans ouvrir l'app après reboot jusqu'à la mesure, même appareil,
uptime décroissante. Aucune conclusion si uptime ne prouve pas reboot ou
si l'opérateur a relancé manuellement ; absence de mesure temporelle exacte
de la reprise. Si échec, réactiver protection manuellement.

Références AOSP (lecture 18 décembre 2026) :
- https://android.googlesource.com/platform/frameworks/base/+/master/services/core/java/com/android/server/VpnManagerService.java
- https://android.googlesource.com/platform/frameworks/base/+/fad3000857b27b38a0eaa3f5249dac98eb6303dd/services/core/java/com/android/server/connectivity/Vpn.java
- https://android.googlesource.com/platform/frameworks/base/+/661351a645dff4a0d68e192f0575fac64700eaf7/core/java/android/net/VpnManager.java

Endurance comparative 24h reportée explicitement par PO, pas supprimée.
Le test d'observation proposé ne mesure pas seul l'écart de consommation
attribuable à l'application. Reprise, surcoût DNS, endurance, revue de
distribution et autorisation finale restent ouverts. Aucun changement de
l'APK signé, ni publication, ni nouvelle signature. Aucun verrou levé.

## Résolution observée de la reprise — mêmes octets signés

- Premier rapport VPN (SHA256 e85fd078db84a8c19b4b01b3c48baf7746031fe1928003b3adf66470d891d7e4) : propriétaire exact avant reboot, 0 réseau VPN à uptime 64,46 s après reboot, aucune reprise constatée.
- Second rapport (SHA256 a39f73aece731dd1186e9e951a0f5172afaf393736894170c0e46f34ba7fa608) : propriétaire exact et un réseau avant/après, uptime 208,49 → 61,09 s, pas de lancement manuel déclaré. Pas de preuve du délai exact. Toujours-on recommandé dans le cahier des charges, pas de contrainte de lockdown.
- PostBoot (SHA256 81ad5ef8f6bfea4cf04ac86d701026d4e4f903af04b7fcc79732b7c7edcd6671) : VPN permanent Android correspond au paquet exact, propriétaire contrôlé avant et après, uptime 256,45 → 260,16 s, sonde exacte, nonce 2c97fffd0d8b8c12f5be9154ba8cc3bb, 12/12 combinaisons prévues DNS (4 bénin, 4 Ads, 4 Security). Médiane totale 44,888 ms, max 58,040 ms. Pas de preuve de continuité absolue entre mesures, ni surcoût, ni généralisation.
- Revue hors ligne des quatre fichiers reçus, épingles exactes et refus des anomalies : scripts/review-ci669-physical.py. Peut être rejouée sans Android ni réseau. Résultat REPORTED_PHYSICAL_POSTBOOT_AND_PSS_PASS ; 24 contrôles initiaux transmis par chat distincts, total rapporté 36/36. Aucun verrou levé. Le PO a reporté l'endurance ; la version reste un candidat privé et la distribution publique n'est pas autorisée.
