# Audit Pépouz’ 1.4.2 — politique DNS commune

Base distante : `8d3645a43f32ef2c3e58985c2cf4798a4b1ecb5e` (1.4.1). Base locale : ZIP 1.4.1; empreintes Git des sept fichiers préexistants modifiés comparées au dépôt distant, toutes concordantes. Les autres fichiers n’ont pas tous été comparés.

- Extraction de la logique réelle de DnsVpn dans DnsPolicy, sans dépendance Android; mêmes compteurs, même résolution et mêmes exceptions. Nouveau contrôle du filtre courant après résolution, y compris cache. Si un domaine vient d’être bloqué, produire NXDOMAIN au lieu de renvoyer la réponse obtenue. Une requête déjà envoyée en amont ne peut pas être annulée rétroactivement; une mise à jour après le dernier contrôle et avant écriture reste possible.
- Aucun changement des workers, du code Rust, des identifiants, du branding ou du workflow unique. Publication toujours interdite. Aucun historique de domaines ajouté.
- Tests hors ligne sur 22 domaines intégrés et leurs sous-domaines, types A/AAAA/HTTPS, dix témoins publics, quatre canaux de statistiques; 528 traitements bloqués et 120 témoins autorisés pour ce corpus. Réponses positives simulées, aucune requête publique effectuée. Les tests de canaux ne constituent pas une validation des transports Android.
- 20 540 assertions historiques + 1 329 nouvelles = 21 869 assertions Java, 8 tests Python, contrôle statique branding réussi. Rust/JNI, Android/Lint et APK 1.4.2 non compilés ici (outils indisponibles). Aucun benchmark sur appareil ni mesure de publicité réelle.
