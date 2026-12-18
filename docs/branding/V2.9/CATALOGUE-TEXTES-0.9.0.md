# Catalogue intégral des ressources — Pépouz’ 0.9.0

314 entrées, y compris les trois variantes du pluriel. Les libellés techniques sont conservés par défaut. Les textes proposés non validés ne sont pas appliqués. Les séquences \n et %1$s sont des représentations Android.

### 1. protection_active — Décision validée

**Actuel :** Filtrage actif

**Proposition :** Pépouz’ vous protège

Texte ou disposition validé par le propriétaire.

### 2. protection_reconnecting — Conserver

**Actuel :** Rétablissement de la connexion…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 3. dns_outage — Conserver

**Actuel :** Connexion Internet perturbée

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 4. dns_outage_detail — Reformulation proposée

**Actuel :** Les requêtes prises en charge restent filtrées localement. Certains sites peuvent être inaccessibles. Pépouz’ réessaiera lors des prochaines demandes de connexion autorisées. Vous pouvez mettre la protection en pause.

**Proposition :** Le filtrage local reste actif pour les requêtes prises en charge. Certains sites peuvent être inaccessibles. Pépouz’ réessaiera lors des prochaines connexions autorisées. Vous pouvez mettre la protection en pause.

Simplification sans modification intentionnelle de la fonction.

### 5. dns_outage_udp_only — Conserver

**Actuel :** Connexion perturbée · protection limitée

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 6. dns_outage_udp_detail — Reformulation proposée

**Actuel :** Certains sites peuvent être inaccessibles. Une partie du filtrage réseau ne fonctionne plus. Mettez la protection en pause, puis réactivez-la pour réessayer.

**Proposition :** Certains sites peuvent être inaccessibles. Une partie du filtrage ne fonctionne plus. Mettez la protection en pause, puis réactivez-la.

Simplification sans modification intentionnelle de la fonction.

### 7. protection_inactive — Reformulation proposée

**Actuel :** Protection arrêtée

**Proposition :** Protection désactivée

Simplification sans modification intentionnelle de la fonction.

### 8. filters_initial — Reformulation proposée

**Actuel :** Filtres intégrés : mise à jour nécessaire

**Proposition :** Filtres intégrés : actualisation nécessaire

Simplification sans modification intentionnelle de la fonction.

### 9. filters_date — Reformulation proposée

**Actuel :** Filtres : %1$s

**Proposition :** Dernière actualisation : %1$s

Simplification sans modification intentionnelle de la fonction.

### 10. auto_updates — Intégration contextuelle

**Actuel :** Pépouz’ vérifie les mises à jour disponibles. Le renouvellement des filtres de cette version d’essai n’est pas encore opérationnel. Les mises à jour de l’application sont recherchées sur une connexion non facturée.

Phrase historique remplacée par source_overlay en compilation privée. Transformer l’overlay et la ressource ensemble ; distinguer recherche, vérification, installation et fraîcheur.

### 11. vpn_error — Intégration contextuelle

**Actuel :** Erreur VPN : %1$s

Le paramètre %1$s reste diagnostic ; éviter de montrer du détail technique sur accueil, l’afficher dans diagnostic.

### 12. app_name — Conserver

**Actuel :** Pépouz\'

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 13. enable_protection — Reformulation proposée

**Actuel :** Activer Pépouz\'

**Proposition :** Activer la protection

Simplification sans modification intentionnelle de la fonction.

### 14. pause_protection — Décision validée

**Actuel :** Faire une pause

**Proposition :** Mettre en pause

Texte ou disposition validé par le propriétaire.

### 15. error_title — Conserver

**Actuel :** Protection indisponible

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 16. retry — Conserver

**Actuel :** Réessayer

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 17. brand_slogan — Conserver

**Actuel :** Naviguez l’esprit tranquille.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 18. brand_active_detail — Intégration contextuelle

**Actuel :** Les applications exclues ne sont pas filtrées.

Conserver avertissement des exclusions actives ; créer un sous-titre normal distinct et visible seulement lorsque les deux filtres sont confirmés.

### 19. brand_pause_detail — Intégration contextuelle

**Actuel :** Activez Pépouz\' pour lancer vos filtres.

Distinguer arrêt volontaire, pause, première ouverture non activée et incident. Ne pas annoncer une interruption temporaire lorsque le VPN est arrêté durablement.

### 20. brand_reconnecting_detail — Reformulation proposée

**Actuel :** Le service tente de rétablir la connexion.

**Proposition :** Pépouz’ essaie de rétablir la connexion.

Simplification sans modification intentionnelle de la fonction.

### 21. brand_error_detail — Décision validée

**Actuel :** Réessayez. Si le problème persiste, ouvrez Réglages, puis Assistance et outils techniques, et Activité et diagnostics.

**Proposition :** Pépouz’ rencontre un problème de fonctionnement

Texte ou disposition validé par le propriétaire.

### 22. brand_notification — Intégration contextuelle

**Actuel :** VPN actif — consultez les filtres dans Pépouz’

Séparer les ressources de notification de celles de l’accueil ; utiliser les titres et messages exacts validés par état. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 23. brand_update_notification — Décision validée

**Actuel :** Pépouz\' : mise à jour disponible

**Proposition :** Mise à jour disponible

Texte ou disposition validé par le propriétaire.

### 24. brand_stop — Conserver

**Actuel :** Désactiver la protection

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 25. brand_diagnostic_title — Conserver

**Actuel :** Diagnostic réseau

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 26. brand_diagnostic_clip — Reformulation proposée

**Actuel :** Pépouz\' diagnostic

**Proposition :** Diagnostic Pépouz’

Simplification sans modification intentionnelle de la fonction.

### 27. brand_version — Conserver

**Actuel :** Pépouz\' %1$s

Conserver paramètres et/ou pluriels.

### 28. brand_limits — Intégration contextuelle

**Actuel :** Le DNS sert à trouver les adresses des sites. Pépouz\' filtre les requêtes DNS prises en charge, sans masquer votre identité. Certaines publicités et les DNS propres aux applications échappent au filtre. Les requêtes DNS autorisées sont transmises via HTTPS à Cloudflare Security ou CleanBrowsing Security en mode protecteur, à Cloudflare ou Google en mode standard. Un seul VPN peut être actif. Pour un VPN permanent, utilisez les réglages Android sans activer le blocage hors VPN.

Conserver les détails DNS, limites VPN, fournisseurs et conseils VPN permanent ; créer séparément le paragraphe À propos validé. Ne jamais présenter le bilan de réglages comme un antivirus.

### 29. tcp_starting — Décision validée

**Actuel :** Activation en cours…

**Proposition :** Activation en cours

Texte ou disposition validé par le propriétaire.

### 30. tcp_degraded — Conserver

**Actuel :** Protection limitée

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 31. tcp_degraded_detail — Reformulation proposée

**Actuel :** Une partie du filtrage réseau ne fonctionne plus (DNS TCP indisponible). Mettez la protection en pause, puis réactivez-la pour réessayer.

**Proposition :** Une partie du filtrage réseau ne fonctionne plus. Mettez la protection en pause, puis réactivez-la. (Détail : DNS TCP indisponible.)

Simplification sans modification intentionnelle de la fonction.

### 32. test_network_consent — Intégration contextuelle

**Actuel :** Autoriser deux requêtes DNS de test par HTTPS (example.com, A et AAAA, via Cloudflare ou Google)

Comparer ce libellé au flux réel de TestCenterActivity (plus que les deux requêtes historiques) ; créer consentement séparé et complet avant toute requête de test. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 33. memory_probe_help — Reformulation proposée

**Actuel :** Préparez la mesure, puis actualisez son état. Quand elle est prête, revenez à l’écran d’accueil du téléphone. Attendez au moins 20 secondes, puis rouvrez Pépouz\'. Le VPN peut rester actif. Aucune mesure continue.

**Proposition :** Préparez la mesure, puis actualisez son état. Lorsqu’elle est prête, revenez à l’écran d’accueil du téléphone. Attendez au moins 20 secondes, puis rouvrez Pépouz’. Le VPN peut rester actif. Aucune mesure continue.

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 34. memory_probe_start — Conserver

**Actuel :** Préparer la mesure

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 35. memory_probe_status — Conserver

**Actuel :** Actualiser l’état

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 36. endurance_title — Reformulation proposée

**Actuel :** Tests de durée et de ressources

**Proposition :** Tests d’endurance et de ressources

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 37. endurance_help — Reformulation proposée

**Actuel :** Le test observe le téléphone sans générer de requêtes ni le maintenir éveillé. Un seul rapport local est conservé : le nouveau remplace le précédent. Activez le VPN pour tester le filtrage. Android peut retarder ou interrompre les mesures. Revenez exporter le rapport. Comparez deux tests similaires, avec et sans VPN.

**Proposition :** Le test observe le téléphone sans générer de requêtes ni le maintenir éveillé. Un nouveau test remplace le rapport local précédent. Activez le VPN pour mesurer le filtrage. Android peut retarder ou interrompre les mesures. Revenez exporter le rapport. Comparez deux tests similaires, avec et sans VPN.

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 38. endurance_30 — Conserver

**Actuel :** Démarrer 30 minutes

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 39. endurance_120 — Conserver

**Actuel :** Démarrer 2 heures

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 40. endurance_1440 — Conserver

**Actuel :** Démarrer 24 heures

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 41. endurance_stop — Conserver

**Actuel :** Terminer le test

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 42. endurance_clear — Conserver

**Actuel :** Effacer le rapport

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 43. endurance_busy — Conserver

**Actuel :** Une opération est en cours.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 44. ui_activity — Conserver

**Actuel :** Activité du filtrage

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 45. ui_updates — Conserver

**Actuel :** Filtres et mises à jour

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 46. ui_refresh — Intégration contextuelle

**Actuel :** Actualiser les filtres et les mises à jour

**Proposition :** Rechercher les mises à jour

Action existante actualise filtres et vérifie APK ; libellé à préciser dans le sous-écran, éviter confusion avec installer.

### 47. ui_install — Intégration contextuelle

**Actuel :** Vérifier et installer la mise à jour

Seule action de vérifier et lancer l’installation ; pas de mise à jour automatique d’APK.

### 48. ui_filter_settings — Intégration contextuelle

**Actuel :** Personnaliser le filtrage

**Proposition :** Exceptions de filtrage

Ne pas supprimer les fonctions distinctes de domaines autorisés, exceptions sécurité et exclusions d’applications.

### 49. ui_domains — Conserver

**Actuel :** Sites autorisés

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 50. ui_apps — Conserver

**Actuel :** Applications exclues de la protection

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 51. ui_android_vpn — Reformulation proposée

**Actuel :** Paramètres VPN Android

**Proposition :** Réglages VPN Android

Simplification sans modification intentionnelle de la fonction.

### 52. ui_diagnostics — Conserver

**Actuel :** Diagnostics et tests

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 53. ui_diagnostic — Décision validée

**Actuel :** Diagnostic réseau

Texte ou disposition validé par le propriétaire.

### 54. ui_device_security — Conserver

**Actuel :** Vérifier la sécurité du téléphone

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 55. ui_test_center — Décision validée

**Actuel :** Vérifier le fonctionnement

Texte ou disposition validé par le propriétaire.

### 56. ui_audit_details — Reformulation proposée

**Actuel :** Détail des tests

**Proposition :** Détails des tests

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 57. ui_limits — Conserver

**Actuel :** À savoir

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 58. ui_back — Conserver

**Actuel :** Retour

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 59. ui_automatic_tests — Conserver

**Actuel :** Tests automatiques

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 60. ui_manual_tests — Reformulation proposée

**Actuel :** Tests manuels sur le téléphone

**Proposition :** Tests manuels

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 61. ui_export — Conserver

**Actuel :** Notes et export du rapport

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 62. ui_run_tests — Décision validée

**Actuel :** Lancer les tests

**Proposition :** Lancer tous les tests

Texte ou disposition validé par le propriétaire. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 63. ui_tests_running — Conserver

**Actuel :** Tests en cours…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 64. ui_notes — Conserver

**Actuel :** Observations facultatives

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 65. ui_expand — Conserver

**Actuel :** Afficher : %1$s

Conserver paramètres et/ou pluriels.

### 66. ui_collapse — Conserver

**Actuel :** Masquer : %1$s

Conserver paramètres et/ou pluriels.

### 67. ui_blocked_label — Décision validée

**Actuel :** Requêtes indésirables bloquées

**Proposition :** Requêtes bloquées

Texte ou disposition validé par le propriétaire.

### 68. ui_lifetime_advertising_count — Intégration contextuelle

**Actuel :** %1$,d requêtes publicitaires et de suivi bloquées

**Proposition :** %1$,d

Scinder montant (%1$,d) et libellé validé Blocages effectués ; conserver compteur publicitaire et suivi, non compteur de toutes les menaces.

### 69. ui_lifetime_advertising_help — Reformulation proposée

**Actuel :** Le compteur de l’accueil cumule les décisions de blocage DNS publicitaires et de suivi, hors menaces de sécurité. Il ne mesure pas les publicités retirées. Les requêtes répétées peuvent être comptées. Le total est enregistré localement par lots ; une interruption brutale peut faire perdre les dernières valeurs.

**Proposition :** Ce total cumule les blocages DNS publicitaires et de suivi, hors menaces de sécurité. Une même requête répétée peut compter plusieurs fois. Il est enregistré localement par lots ; un arrêt brutal peut faire perdre les dernières valeurs.

Simplification sans modification intentionnelle de la fonction.

### 70. ui_lifetime_advertising_unavailable — Reformulation proposée

**Actuel :** Compteur cumulé indisponible.

**Proposition :** Total indisponible.

Simplification sans modification intentionnelle de la fonction.

### 71. ui_lifetime_advertising_save_failed — Conserver

**Actuel :** Le total du compteur n’a pas pu être enregistré.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 72. ui_count_value — Conserver

**Actuel :** %1$,d

Conserver paramètres et/ou pluriels.

### 73. ui_current_tunnel — Conserver

**Actuel :** Session en cours

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 74. ui_last_tunnel — Reformulation proposée

**Actuel :** Dernière session en mémoire

**Proposition :** Dernière session disponible

Simplification sans modification intentionnelle de la fonction.

### 75. ui_short_limits — Conserver

**Actuel :** Le filtrage DNS ne masque pas votre identité et ne bloque pas toutes les publicités.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 76. ui_starting_detail — Décision validée

**Actuel :** Le service de filtrage démarre.

**Proposition :** Pépouz’ prépare votre protection

Texte ou disposition validé par le propriétaire.

### 77. ui_notifications — Conserver

**Actuel :** Notifications Android

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 78. ui_domain_help — Reformulation proposée

**Actuel :** Saisissez les domaines à autoriser (ex. exemple.fr), sans https:// ni chemin. Séparez-les par des virgules ou des lignes. Maximum : 1 024 domaines et 32 768 caractères.

**Proposition :** Saisissez les noms de domaine à autoriser (ex. exemple.fr), sans https:// ni chemin. Séparez-les par des virgules ou des lignes. Limites : 1 024 domaines et 32 768 caractères.

Simplification sans modification intentionnelle de la fonction.

### 79. ui_domain_hint — Conserver

**Actuel :** exemple.fr, autre.fr

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 80. ui_install_checking — Conserver

**Actuel :** Vérification de la mise à jour…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 81. ui_install_authorize — Intégration contextuelle

**Actuel :** Autorisez Pépouz\' à installer les mises à jour dans les réglages Android. Revenez ici, puis relancez « Vérifier et installer la mise à jour ». Aucune installation automatique.

Autorisation Android distincte, aucune installation automatique, conserver chemin de retour.

### 82. ui_memory_section — Conserver

**Actuel :** Mesure de la mémoire

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 83. ui_transition — Conserver

**Actuel :** Changement en cours…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 84. ui_transition_detail — Conserver

**Actuel :** Pépouz’ change d’état.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 85. ui_domain_invalid — Reformulation proposée

**Actuel :** Domaine non reconnu. Saisissez un nom comme exemple.fr, sans https:// ni chemin.

**Proposition :** Nom de domaine non reconnu. Utilisez un nom comme exemple.fr, sans https:// ni chemin.

Simplification sans modification intentionnelle de la fonction.

### 86. ui_exceptions_saved — Conserver

**Actuel :** Exceptions enregistrées et appliquées.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 87. ui_exceptions_pending — Reformulation proposée

**Actuel :** Exceptions enregistrées, mais non appliquées. Réessayez.

**Proposition :** Exceptions enregistrées, mais pas encore appliquées. Réessayez.

Simplification sans modification intentionnelle de la fonction.

### 88. ui_replace_report — Conserver

**Actuel :** Remplacer le rapport précédent ?

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 89. ui_replace_report_detail — Reformulation proposée

**Actuel :** Le nouveau test remplace le rapport local. Exportez-le d’abord pour le conserver.

**Proposition :** Le nouveau test remplace le rapport local précédent. Exportez-le d’abord si vous souhaitez le conserver.

Simplification sans modification intentionnelle de la fonction.

### 90. ui_clear_report — Conserver

**Actuel :** Effacer le rapport local ?

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 91. ui_clear_report_detail — Conserver

**Actuel :** Le rapport sera effacé de cet appareil. Les fichiers déjà exportés ne seront pas modifiés.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 92. ui_domain_limit — Conserver

**Actuel :** Maximum : 1 024 domaines et 32 768 caractères. Réduisez la liste avant de l’enregistrer.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 93. ui_apps_confirm_title — Intégration contextuelle

**Actuel :** Désactiver les deux protections pour ces applications ?

**Proposition :** Exclure les applications sélectionnées ?

Sélection potentiellement multiple : utiliser un singulier/pluriel cohérent, ne pas restreindre le comportement existant.

### 94. ui_apps_loading — Conserver

**Actuel :** Chargement des applications…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 95. ui_apps_failed — Conserver

**Actuel :** Impossible de charger les applications. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 96. ui_install_permission_title — Conserver

**Actuel :** Autorisation Android nécessaire

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 97. ui_install_open_settings — Conserver

**Actuel :** Ouvrir les réglages

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 98. ui_install_settings_failed — Conserver

**Actuel :** Réglages indisponibles. Vérifiez les autorisations dans Android.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 99. ui_apps_not_visible — Reformulation proposée

**Actuel :** Application exclue, non visible dans la liste actuelle

**Proposition :** Application exclue absente de la liste actuelle

Simplification sans modification intentionnelle de la fonction.

### 100. ui_apps_pending — Reformulation proposée

**Actuel :** Certaines exclusions enregistrées ne correspondent pas au VPN actif. Vérifiez la liste ou réactivez le filtrage.

**Proposition :** Le VPN actif n’utilise pas certaines exclusions enregistrées. Vérifiez la liste ou réactivez le filtrage.

Simplification sans modification intentionnelle de la fonction.

### 101. ui_apps_write_failed — Reformulation proposée

**Actuel :** Enregistrement non confirmé. Vérifiez vos exclusions avant de continuer.

**Proposition :** Enregistrement des exclusions non confirmé. Vérifiez la liste avant de continuer.

Simplification sans modification intentionnelle de la fonction.

### 102. ui_apps_reload_failed — Conserver

**Actuel :** Exclusions enregistrées. Mettez le filtrage en pause, puis réactivez-le pour les appliquer.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 103. ui_audit_comparison — Conserver

**Actuel :** Comparer les tests

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 104. ui_exceptions_unapplied — Reformulation proposée

**Actuel :** Exceptions DNS : modifications non appliquées.

**Proposition :** Modifications des exceptions DNS non appliquées.

Simplification sans modification intentionnelle de la fonction.

### 105. ui_security_status — Conserver

**Actuel :** Protection contre les menaces

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 106. ui_tab_home — Conserver

**Actuel :** Accueil

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 107. ui_tab_protection — Conserver

**Actuel :** Protection

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 108. ui_tab_activity — Conserver

**Actuel :** Activité

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 109. ui_tab_settings — Conserver

**Actuel :** Réglages

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 110. notification_channel_vpn — Reformulation proposée

**Actuel :** Filtrage DNS

**Proposition :** État de la protection

Simplification sans modification intentionnelle de la fonction.

### 111. notification_channel_updates — Conserver

**Actuel :** Mises à jour

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 112. notification_update_ready — Intégration contextuelle

**Actuel :** Ouvrez Pépouz\' pour vérifier et installer la mise à jour.

**Proposition :** Une nouvelle version de Pépouz’ est disponible.

Notification ponctuelle après vérification effective uniquement, pas simple découverte d’une URL.

### 113. ui_test_center_title — Intégration contextuelle

**Actuel :** Pépouz\' — Tests et audits

**Proposition :** Vérifier le fonctionnement

Remplacer le titre, conserver séparation des tests intérieurs, externes, manuels et mesures passives.

### 114. ui_cyber_tests — Conserver

**Actuel :** Tester la protection contre les menaces

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 115. ui_tests_intro — Intégration contextuelle

**Actuel :** Vérifiez le fonctionnement de Pépouz\'. Les tests réseau sont facultatifs. Aucun rapport n’est envoyé automatiquement. Les tests internes ne prouvent pas que le trafic passe par le VPN.

Conserver le consentement, absence d’envoi automatique, tests internes ≠ preuve TUN. Ne pas remplacer par une promesse générique. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 116. ui_security_intro — Reformulation proposée

**Actuel :** Vérifiez certains réglages Android et les autorisations des applications visibles. Ce bilan est séparé des tests automatiques.

**Proposition :** Vérifiez certains réglages Android et les autorisations des applications visibles. Ce bilan est distinct des tests automatiques.

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 117. ui_audit_stop_previous — Conserver

**Actuel :** Le test précédent est encore en cours d’arrêt.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 118. ui_audit_restore_lost — Reformulation proposée

**Actuel :** Les résultats précédents ne sont plus disponibles. Relancez les tests.

**Proposition :** Résultats précédents indisponibles. Relancez les tests.

Simplification sans modification intentionnelle de la fonction.

### 119. ui_audit_import_need_test — Conserver

**Actuel :** Terminez un test complet avant d’importer des résultats.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 120. ui_audit_import_interrupted — Conserver

**Actuel :** Import interrompu. Relancez l’import.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 121. ui_audit_import_invalid — Reformulation proposée

**Actuel :** Impossible de lire ce fichier de résultats. Choisissez un fichier valide et compatible.

**Proposition :** Fichier de résultats illisible ou incompatible. Choisissez un autre fichier.

Simplification sans modification intentionnelle de la fonction.

### 122. ui_audit_picker_unavailable — Reformulation proposée

**Actuel :** Impossible d’ouvrir le choix du fichier. Réessayez.

**Proposition :** Impossible d’ouvrir le sélecteur de fichiers. Réessayez.

Simplification sans modification intentionnelle de la fonction.

### 123. ui_audit_export_lost — Conserver

**Actuel :** Le rapport temporaire a été perdu. Relancez l’export.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 124. ui_audit_comparison_ready — Conserver

**Actuel :** Deux tests disponibles. Vérifiez les conditions avant de comparer.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 125. ui_audit_comparison_empty — Conserver

**Actuel :** Aucun test de référence sélectionné.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 126. ui_audit_reference_need_test — Conserver

**Actuel :** Terminez un test complet.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 127. ui_audit_import_help — Conserver

**Actuel :** L’origine des résultats importés n’est pas confirmée. Seules les valeurs sont affichées, sans conclusion ni calcul d’écart.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 128. ui_audit_comparison_help — Reformulation proposée

**Actuel :** Choisissez un test de référence. Effectuez les deux tests dans des conditions similaires. La référence est conservée uniquement dans cet écran.

**Proposition :** Choisissez un test de référence, puis réalisez les deux tests dans des conditions similaires. La référence est conservée uniquement dans cet écran.

Simplification sans modification intentionnelle de la fonction. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 129. ui_vpn_start_failed — Reformulation proposée

**Actuel :** Impossible de démarrer le filtrage. Réessayez.

**Proposition :** Impossible d’activer la protection. Réessayez.

Simplification sans modification intentionnelle de la fonction.

### 130. ui_update_invalid — Intégration contextuelle

**Actuel :** Mise à jour invalide ou trop ancienne.

Distinguer signature/identité/fraîcheur si le moteur peut le prouver seulement.

### 131. ui_update_install_failed — Reformulation proposée

**Actuel :** Installation indisponible. Réessayez.

**Proposition :** Impossible de lancer l’installation. Réessayez.

Simplification sans modification intentionnelle de la fonction.

### 132. ui_home_shortcuts — Conserver

**Actuel :** Accès rapides

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 133. ui_home_security — Conserver

**Actuel :** Sécurité du téléphone

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 134. ui_home_no_history — Conserver

**Actuel :** Aucun historique de navigation conservé. Les compteurs de session sont distincts du total publicitaire cumulé.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 135. ui_protection_cyber_help — Conserver

**Actuel :** Cette protection peut limiter l’accès aux sites dangereux connus. Elle ne remplace pas un antivirus.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 136. ui_protection_device_help — Reformulation proposée

**Actuel :** Vérifiez certains réglages de sécurité de votre téléphone. Ce bilan ne détecte pas les infections.

**Proposition :** Ce bilan vérifie certains réglages de votre téléphone. Il ne détecte pas les infections.

Simplification sans modification intentionnelle de la fonction.

### 137. ui_protection_domains_help — Reformulation proposée

**Actuel :** Autorisez un site si le filtre publicitaire gêne son fonctionnement. Cette exception ne modifie pas les règles de sécurité.

**Proposition :** Autorisez un site si le filtre publicitaire gêne son fonctionnement. Cette exception ne désactive pas la protection contre les menaces.

Simplification sans modification intentionnelle de la fonction.

### 138. ui_protection_apps_help — Intégration contextuelle

**Actuel :** Les applications choisies ne bénéficieront ni du blocage publicitaire ni de la protection contre les menaces de Pépouz\'.

**Proposition :** Les applications sélectionnées ne bénéficieront plus du blocage publicitaire ni de la protection contre les menaces de Pépouz’.

Cette aide existe à deux endroits (description et confirmation) ; vérifier formulations selon nombre sélectionné.

### 139. ui_protection_settings_failed — Reformulation proposée

**Actuel :** Réglages VPN indisponibles. Ouvrez les paramètres de votre téléphone.

**Proposition :** Impossible d’ouvrir les réglages VPN. Ouvrez les paramètres Android.

Simplification sans modification intentionnelle de la fonction.

### 140. ui_protection_pause_title — Décision validée

**Actuel :** Mettre le filtrage en pause ?

**Proposition :** Mettre la protection en pause ?

Texte ou disposition validé par le propriétaire.

### 141. ui_protection_pause_detail — Décision validée

**Actuel :** Le filtrage sera suspendu pendant 5 minutes, puis reprendra automatiquement si Android le permet. Si Android impose le blocage hors VPN, Internet peut être interrompu.

**Proposition :** Votre protection sera interrompue pendant 5 minutes, puis reprendra automatiquement si Android le permet. Internet peut être interrompu si le blocage hors VPN est activé.

Texte ou disposition validé par le propriétaire.

### 142. ui_advanced_settings — Intégration contextuelle

**Actuel :** Assistance et outils techniques

**Proposition :** Outils avancés

Nouvelle organisation : conserver toutes les actions des sous-menus existants, tests de navigation/lifecycle à adapter sans supprimer des garde-fous.

### 143. ui_advanced_protection — Décision validée

**Actuel :** Options de protection

Texte ou disposition validé par le propriétaire.

### 144. ui_advanced_activity — Intégration contextuelle

**Actuel :** Activité et diagnostics

Destination interne de navigation. Revoir groupes de réglages sans supprimer accès aux tests.

### 145. ui_filters_active — Intégration contextuelle

**Actuel :** Protection active

**Proposition :** Pépouz’ vous protège

Ne jamais utiliser le titre affirmatif lorsque l’état des filtres est partiel, inconnu ou indisponible.

### 146. ui_filters_partial — Décision validée

**Actuel :** Protection partielle

**Proposition :** Protection limitée

Texte ou disposition validé par le propriétaire.

### 147. ui_filters_partial_detail — Intégration contextuelle

**Actuel :** Un seul des deux filtres est actif.

**Proposition :** Une partie de votre protection est indisponible

Ne pas masquer le sous-titre ; préserver l’information des couches indisponibles.

### 148. ui_filters_checking — Décision validée

**Actuel :** Protection à vérifier

**Proposition :** Vérification nécessaire

Texte ou disposition validé par le propriétaire.

### 149. ui_filters_checking_detail — Décision validée

**Actuel :** L’état des filtres n’est pas encore confirmé.

**Proposition :** L’état de votre protection n’a pas pu être confirmé

Texte ou disposition validé par le propriétaire.

### 150. ui_cyber_remote_configured — Intégration contextuelle

**Actuel :** DNS protecteur configuré.

Un profil configuré n’est pas une preuve de fonctionnement : ne pas remplacer par un statut affirmatif.

### 151. ui_cyber_remote_recipe — Intégration contextuelle

**Actuel :** DNS protecteur configuré (qualification en cours).

Mention de qualification conservée en recette uniquement ; adapter selon preuve disponible.

### 152. ui_cyber_on — Conserver

**Actuel :** Protection contre les menaces active.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 153. ui_cyber_off — Conserver

**Actuel :** Protection contre les menaces désactivée.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 154. ui_cyber_unavailable — Conserver

**Actuel :** Protection contre les menaces indisponible.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 155. ui_cyber_unconfirmed — Conserver

**Actuel :** Protection contre les menaces non confirmée.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 156. ui_boot_choice_failed — Reformulation proposée

**Actuel :** Le choix de démarrage automatique n’a pas pu être enregistré.

**Proposition :** Impossible d’enregistrer le choix de démarrage automatique.

Simplification sans modification intentionnelle de la fonction.

### 157. ui_protection_permission_title — Décision validée

**Actuel :** Autorisation VPN nécessaire

**Proposition :** Activer votre protection

Texte ou disposition validé par le propriétaire.

### 158. ui_protection_permission_detail — Intégration contextuelle

**Actuel :** Android demande votre accord pour filtrer les requêtes DNS avec un VPN local. Un seul VPN peut être actif. Pépouz\' redémarre avec le téléphone si Android le permet. Il ne masque pas votre identité et ne bloque pas toutes les publicités.

**Proposition :** Android vous demande l’autorisation d’utiliser un VPN local pour permettre à Pépouz’ de fonctionner. Un seul VPN peut être actif à la fois.

Texte approuvé et avertissements additionnels à rendre accessibles avant l’autorisation (VPN local, autre VPN, pas d’anonymat/blocage total).

### 159. ui_protection_continue — Intégration contextuelle

**Actuel :** Continuer

Consentement Android après bouton Continuer : conserver garde-fou.

### 160. ui_count_missing — Conserver

**Actuel :** —

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 161. ui_no_tunnel — Conserver

**Actuel :** Aucune session disponible

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 162. ui_activity_count_help — Reformulation proposée

**Actuel :** Une requête bloquée ne correspond pas forcément à une publicité.

**Proposition :** Une requête bloquée ne correspond pas nécessairement à une publicité.

Simplification sans modification intentionnelle de la fonction.

### 163. ui_activity_diagnostic_help — Conserver

**Actuel :** Consultez les mesures disponibles, sans lancer de test réseau.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 164. ui_activity_tests_help — Conserver

**Actuel :** Vérifiez le fonctionnement de Pépouz\' et exportez un rapport.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 165. ui_diagnostic_no_data — Conserver

**Actuel :** Aucune mesure de filtrage disponible.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 166. ui_diagnostic_summary — Reformulation proposée

**Actuel :** Requêtes traitées : %1$,d\nRequêtes bloquées : %2$,d\nRequêtes DNS en échec : %3$,d

**Proposition :** Requêtes traitées : %1$,d\nRequêtes bloquées : %2$,d\nRequêtes en échec : %3$,d

Simplification sans modification intentionnelle de la fonction.

### 167. ui_diagnostic_privacy — Conserver

**Actuel :** Aucun domaine ni adresse enregistré. Ce diagnostic ne lance aucun test réseau.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 168. ui_diagnostic_details — Conserver

**Actuel :** Détails techniques

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 169. ui_diagnostic_copy — Conserver

**Actuel :** Copier le rapport

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 170. ui_settings_updates_help — Intégration contextuelle

**Actuel :** Pépouz’ recherche les mises à jour disponibles. Dans cette version d’essai, le renouvellement des filtres n’est pas encore opérationnel.

Même dépendance source_overlay : ne pas supprimer la phrase d’ancrage avant adaptation contrôlée des tests/construction.

### 171. ui_settings_notifications_title — Conserver

**Actuel :** Notifications

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 172. ui_settings_notifications_help — Conserver

**Actuel :** Choisissez les notifications dans les réglages de votre téléphone.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 173. ui_settings_notifications_failed — Conserver

**Actuel :** Impossible d’ouvrir les notifications. Ouvrez les réglages Android.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 174. ui_settings_privacy_title — Conserver

**Actuel :** Confidentialité

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 175. ui_settings_privacy_help — Intégration contextuelle

**Actuel :** Aucun historique des sites visités. Les rapports restent sur votre téléphone, sauf si vous choisissez de les exporter ou de les partager.

**Proposition :** Votre historique de navigation n’est ni enregistré ni collecté par Pépouz’. Le filtrage s’effectue directement sur votre smartphone. Lorsque nécessaire, les requêtes DNS sont transmises à des fournisseurs DNS tiers via une connexion chiffrée.

Préserver en plus les droits d’export et les informations sur les fournisseurs DNS effectivement utilisés.

### 176. ui_dns_privacy_standard — Conserver

**Actuel :** Les noms de domaine nécessaires à la résolution DNS sont transmis par connexion chiffrée à Cloudflare ou Google. Ces fournisseurs appliquent leurs propres règles de confidentialité.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 177. ui_dns_privacy_protective — Conserver

**Actuel :** Le mode DNS sécurisé utilise Cloudflare Security et CleanBrowsing Security. Les noms de domaine nécessaires à la résolution leur sont transmis par connexion chiffrée. Le mode standard utilise Cloudflare ou Google. Ces fournisseurs appliquent leurs propres règles de confidentialité.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 178. ui_settings_about_title — Conserver

**Actuel :** À propos de Pépouz\'

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 179. ui_settings_about_help — Intégration contextuelle

**Actuel :** Pépouz’ est une application gratuite conçue pour rendre votre quotidien numérique plus agréable et plus sûr. Elle réduit les publicités et les traqueurs indésirables et contribue à limiter l’accès aux sites dangereux connus lorsque la protection correspondante est disponible.\n\nNotre ambition : rendre la protection numérique accessible à tous, sans connaissances techniques ni réglages compliqués.\n\nSans publicité intégrée, sans abonnement et sans compte. Aucun historique de navigation enregistré par Pépouz’. Le filtrage ne bloque pas toutes les publicités et ne remplace pas un antivirus.

**Proposition :** Pépouz’ réduit les publicités indésirables, limite les traqueurs et contribue à vous protéger des applications et sites malveillants. Son fonctionnement est automatique, léger et discret.\n\n- 100 % gratuit\n- Sans publicité intégrée\n- Sans collecte de vos données personnelles\n- Sans abonnement\n- Sans compte\n\nNotre ambition : rendre la protection numérique accessible à tous, sans connaissances techniques ni réglages compliqués.

Texte approuvé, paragraphes à répartir en sections lisibles ; limiter la portée aux connexions DNS. Pas d’analyse antivirus des APK.

### 180. ui_appearance_title — Conserver

**Actuel :** Apparence

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 181. ui_appearance_help — Conserver

**Actuel :** Choisissez le thème de Pépouz\' sans modifier celui du téléphone.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 182. ui_appearance_current — Conserver

**Actuel :** Thème : %1$s

Conserver paramètres et/ou pluriels. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 183. ui_appearance_system — Conserver

**Actuel :** Comme le téléphone

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 184. ui_appearance_light — Conserver

**Actuel :** Clair

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 185. ui_appearance_dark — Conserver

**Actuel :** Sombre

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 186. ui_appearance_apply — Conserver

**Actuel :** Appliquer

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 187. ui_audit_no_tests — Conserver

**Actuel :** Aucun test automatique lancé.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 188. ui_audit_starting — Conserver

**Actuel :** Démarrage des tests…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 189. ui_audit_stopping — Conserver

**Actuel :** Arrêt des tests en cours…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 190. ui_audit_phase — Conserver

**Actuel :** Étape %1$d sur %2$d — %3$s

Conserver paramètres et/ou pluriels.

### 191. ui_audit_wait_tests — Conserver

**Actuel :** Attendez la fin des tests pour exporter le rapport.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 192. ui_audit_wait_preparation — Reformulation proposée

**Actuel :** Préparation du rapport ou de l’import en cours…

**Proposition :** Préparation du rapport ou de l’import…

Simplification sans modification intentionnelle de la fonction.

### 193. ui_audit_wait_destination — Reformulation proposée

**Actuel :** Terminez ou annulez le choix du fichier.

**Proposition :** Terminez ou annulez la sélection du fichier.

Simplification sans modification intentionnelle de la fonction.

### 194. ui_security_apps_title — Conserver

**Actuel :** Autorisations des applications

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 195. ui_security_apps_scope — Conserver

**Actuel :** Seules les applications visibles dans le lanceur sont examinées. Une autorisation ne prouve ni son utilisation ni une infection.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 196. ui_security_apps_partial — Conserver

**Actuel :** Résultat partiel.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 197. ui_security_apps_empty — Conserver

**Actuel :** Aucune application à afficher.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 198. ui_security_apps_unavailable — Reformulation proposée

**Actuel :** Aucune application n’a pu être examinée.

**Proposition :** Impossible d’examiner les applications.

Simplification sans modification intentionnelle de la fonction.

### 199. ui_security_apps_select — Conserver

**Actuel :** Choisissez une application pour ouvrir ses réglages.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 200. ui_security_settings_unavailable — Conserver

**Actuel :** Réglages indisponibles. Ouvrez les réglages Android.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 201. ui_security_export_busy — Conserver

**Actuel :** Un export est déjà en cours.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 202. ui_security_file_unavailable — Reformulation proposée

**Actuel :** Impossible d’ouvrir le choix du fichier. Réessayez.

**Proposition :** Impossible d’ouvrir le sélecteur de fichiers. Réessayez.

Simplification sans modification intentionnelle de la fonction.

### 203. ui_security_report_lost — Reformulation proposée

**Actuel :** Le rapport temporaire a été perdu. Relancez le bilan, puis l’export.

**Proposition :** Rapport temporaire indisponible. Relancez le bilan, puis l’export.

Simplification sans modification intentionnelle de la fonction.

### 204. ui_security_destination_unavailable — Conserver

**Actuel :** Emplacement indisponible ou non autorisé. Choisissez un autre emplacement.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 205. ui_security_report_saved — Conserver

**Actuel :** Bilan enregistré.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 206. ui_security_report_failed — Conserver

**Actuel :** Enregistrement impossible. Le fichier peut être incomplet.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 207. ui_security_save_failed — Conserver

**Actuel :** Enregistrement impossible. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 208. ui_security_test_failed — Conserver

**Actuel :** Impossible de terminer les tests. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 209. ui_security_apps_count (one) — Conserver

**Actuel :** %d application examinée.

Conserver paramètres et/ou pluriels.

### 210. ui_security_apps_count (many) — Conserver

**Actuel :** %d applications examinées.

Conserver paramètres et/ou pluriels.

### 211. ui_security_apps_count (other) — Conserver

**Actuel :** %d applications examinées.

Conserver paramètres et/ou pluriels.

### 212. ui_audit_interrupted — Conserver

**Actuel :** Tests interrompus. Relancez-les.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 213. ui_audit_confirm_conditions — Conserver

**Actuel :** Confirmez que les deux tests ont été réalisés dans des conditions similaires : charge, température, état du VPN et filtres. Les différences ne prouvent pas un gain de performance.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 214. ui_diagnostic_loading — Conserver

**Actuel :** Préparation du diagnostic…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 215. ui_diagnostic_failed — Conserver

**Actuel :** Impossible de préparer le diagnostic. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 216. ui_update_check_failed — Conserver

**Actuel :** Impossible de vérifier la mise à jour. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 217. ui_domain_list_help — Conserver

**Actuel :** Ajoutez les sites à autoriser. Touchez un site pour le retirer. Les modifications ne prennent effet qu’après validation.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 218. ui_domain_single_label — Reformulation proposée

**Actuel :** Nom du site

**Proposition :** Nom de domaine

Simplification sans modification intentionnelle de la fonction.

### 219. ui_domain_single_hint — Conserver

**Actuel :** exemple.fr

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 220. ui_domain_search_label — Conserver

**Actuel :** Rechercher un site

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 221. ui_domain_search_empty — Conserver

**Actuel :** Aucun site ne correspond à la recherche.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 222. ui_domain_empty — Conserver

**Actuel :** Aucun site autorisé manuellement.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 223. ui_domain_add — Conserver

**Actuel :** Ajouter un site

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 224. ui_domain_duplicate — Conserver

**Actuel :** Ce site est déjà dans la liste.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 225. ui_domain_remove_named — Conserver

**Actuel :** Retirer %1$s

Conserver paramètres et/ou pluriels.

### 226. ui_domain_remove — Conserver

**Actuel :** Retirer

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 227. ui_domain_remove_title — Conserver

**Actuel :** Retirer ce site ?

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 228. ui_domain_remove_detail — Conserver

**Actuel :** %1$s pourra de nouveau être bloqué après validation.

Conserver paramètres et/ou pluriels.

### 229. ui_domain_apply — Conserver

**Actuel :** Appliquer les modifications

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 230. ui_domain_finish_input — Conserver

**Actuel :** Ajoutez ce site ou videz le champ avant de valider.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 231. ui_security_scan_busy — Conserver

**Actuel :** Une vérification est déjà en cours. Réessayez ensuite.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 232. ui_security_scan_failed — Conserver

**Actuel :** Impossible de vérifier les applications. Réessayez.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 233. ui_domain_discard_title — Conserver

**Actuel :** Abandonner les modifications ?

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 234. ui_domain_discard_detail — Conserver

**Actuel :** Vos modifications ne sont pas appliquées. Elles seront perdues si vous quittez cet écran.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 235. ui_domain_keep_editing — Reformulation proposée

**Actuel :** Continuer la modification

**Proposition :** Continuer les modifications

Simplification sans modification intentionnelle de la fonction.

### 236. ui_domain_discard — Conserver

**Actuel :** Abandonner

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 237. ui_domain_restore_conflict — Reformulation proposée

**Actuel :** La liste a changé. Rouvrez les sites autorisés.

**Proposition :** La liste a changé. Rouvrez l’écran des sites autorisés.

Simplification sans modification intentionnelle de la fonction.

### 238. experimental_lean_app_name — Intégration contextuelle

**Actuel :** Pépouz\' — Test allégé

Nom test allégé distinct conservé.

### 239. experimental_app_name — Intégration contextuelle

**Actuel :** Pépouz\' — Test DNS

Nom debug distinct conservé pour empêcher confusion/installation erronée.

### 240. experimental_security_enable — Conserver

**Actuel :** Activer la protection contre les menaces

Conserver précision technique, identité, notice ou distinction de variante.

### 241. experimental_security_disable — Conserver

**Actuel :** Désactiver la protection contre les menaces

Conserver précision technique, identité, notice ou distinction de variante.

### 242. experimental_security_pending — Conserver

**Actuel :** Modification en cours…

Conserver précision technique, identité, notice ou distinction de variante. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 243. experimental_security_failed — Conserver

**Actuel :** Modification non confirmée. Vérifiez l’état affiché et réessayez.

Conserver précision technique, identité, notice ou distinction de variante. Aucune référence statique R.string/@string repérée dans les sources examinées ; vérifier usages dynamiques et overlays avant retrait.

### 244. experimental_security_pending_named — Conserver

**Actuel :** Protection contre les menaces : modification en cours…

Conserver précision technique, identité, notice ou distinction de variante.

### 245. experimental_advertising_pending_named — Conserver

**Actuel :** Filtre publicitaire : modification en cours…

Conserver précision technique, identité, notice ou distinction de variante.

### 246. experimental_security_failed_named — Conserver

**Actuel :** Protection contre les menaces : modification non confirmée. Réessayez.

Conserver précision technique, identité, notice ou distinction de variante.

### 247. experimental_advertising_failed_named — Conserver

**Actuel :** Filtre publicitaire : modification non confirmée. Réessayez.

Conserver précision technique, identité, notice ou distinction de variante.

### 248. experimental_security_apply_failed_named — Conserver

**Actuel :** Protection contre les menaces : choix enregistré, application non confirmée. Réessayez.

Conserver précision technique, identité, notice ou distinction de variante.

### 249. experimental_advertising_apply_failed_named — Conserver

**Actuel :** Filtre publicitaire : choix enregistré, application non confirmée. Réessayez.

Conserver précision technique, identité, notice ou distinction de variante.

### 250. experimental_security_mismatch — Conserver

**Actuel :** Le choix de protection contre les menaces enregistré ne correspond pas à la configuration appliquée.

Conserver précision technique, identité, notice ou distinction de variante.

### 251. experimental_advertising_mismatch — Conserver

**Actuel :** Le choix publicitaire enregistré ne correspond pas à la configuration appliquée.

Conserver précision technique, identité, notice ou distinction de variante.

### 252. experimental_security_wait — Conserver

**Actuel :** Vos choix seront appliqués au chargement des filtres.

Conserver précision technique, identité, notice ou distinction de variante.

### 253. experimental_security_choice_help — Conserver

**Actuel :** Les deux filtres sont indépendants. Ces commandes ne coupent pas le VPN et ne téléchargent pas de liste.

Conserver précision technique, identité, notice ou distinction de variante.

### 254. experimental_advertising_heading — Conserver

**Actuel :** Blocage publicitaire

Conserver précision technique, identité, notice ou distinction de variante.

### 255. experimental_advertising_help — Conserver

**Actuel :** Ce filtre réduit les publicités et les traqueurs en bloquant certaines demandes de connexion. Il fonctionne indépendamment de la protection contre les menaces.

Conserver précision technique, identité, notice ou distinction de variante.

### 256. experimental_advertising_enable — Conserver

**Actuel :** Activer le filtre publicitaire

Conserver précision technique, identité, notice ou distinction de variante.

### 257. experimental_advertising_disable — Conserver

**Actuel :** Désactiver le filtre publicitaire

Conserver précision technique, identité, notice ou distinction de variante.

### 258. experimental_advertising_saved_on — Conserver

**Actuel :** Choix demandé : filtre publicitaire au démarrage.

Conserver précision technique, identité, notice ou distinction de variante.

### 259. experimental_advertising_saved_off — Conserver

**Actuel :** Choix demandé : sans filtre publicitaire au démarrage.

Conserver précision technique, identité, notice ou distinction de variante.

### 260. experimental_security_saved_on — Conserver

**Actuel :** Choix demandé : protection contre les menaces au démarrage.

Conserver précision technique, identité, notice ou distinction de variante.

### 261. experimental_security_saved_off — Conserver

**Actuel :** Choix demandé : sans protection contre les menaces au démarrage.

Conserver précision technique, identité, notice ou distinction de variante.

### 262. experimental_security_not_loaded — Conserver

**Actuel :** Protection contre les menaces en attente.

Conserver précision technique, identité, notice ou distinction de variante.

### 263. experimental_advertising_wait — Conserver

**Actuel :** Filtre publicitaire en attente.

Conserver précision technique, identité, notice ou distinction de variante.

### 264. experimental_advertising_off — Conserver

**Actuel :** Filtre publicitaire désactivé.

Conserver précision technique, identité, notice ou distinction de variante.

### 265. experimental_advertising_on — Conserver

**Actuel :** Filtre publicitaire actif.

Conserver précision technique, identité, notice ou distinction de variante.

### 266. ui_advertising_unavailable — Conserver

**Actuel :** Filtre publicitaire indisponible. Il peut être absent ou expiré.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 267. experimental_advertising_unconfirmed — Conserver

**Actuel :** Filtre publicitaire configuré. Activité non confirmée.

Conserver précision technique, identité, notice ou distinction de variante.

### 268. experimental_no_filter_title — Conserver

**Actuel :** Aucun filtre actif

Conserver précision technique, identité, notice ou distinction de variante.

### 269. experimental_no_filter_detail — Conserver

**Actuel :** Le VPN est démarré, mais aucun des deux filtres ne bloque actuellement de domaines.

Conserver précision technique, identité, notice ou distinction de variante.

### 270. ui_security_exceptions — Conserver

**Actuel :** Exceptions de sécurité

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 271. ui_security_exceptions_warning — Reformulation proposée

**Actuel :** Autoriser un domaine et ses sous-domaines peut vous exposer à une menace. Modifiez cette liste uniquement si vous êtes certain de votre choix. Le filtre publicitaire reste indépendant.

**Proposition :** Les sites et leurs sous-domaines autorisés ne bénéficieront plus du filtre de sécurité de Pépouz’. Cela peut vous exposer à une menace. Le filtre publicitaire reste indépendant. Ne confirmez que si vous leur faites confiance.

Simplification sans modification intentionnelle de la fonction.

### 272. ui_security_exceptions_confirm_title — Intégration contextuelle

**Actuel :** Confirmer les exceptions de sécurité ?

**Proposition :** Autoriser les sites concernés ?

Éditeur modifiant plusieurs domaines ; confirmation doit couvrir tous les ajouts sans suggérer que le filtre publicitaire est aussi désactivé.

### 273. ui_security_exceptions_confirm — Intégration contextuelle

**Actuel :** Confirmer

Bouton partagé pour applications et sites : créer Confirmer l’exclusion / Autoriser distincts, préserver actions et confirmation.

### 274. ui_security_exceptions_active — Reformulation proposée

**Actuel :** Certains sites sont exemptés de la protection de sécurité.

**Proposition :** Certains sites sont exclus du filtre de sécurité.

Simplification sans modification intentionnelle de la fonction.

### 275. ui_security_and_app_exceptions_active — Reformulation proposée

**Actuel :** Certaines applications ne sont pas filtrées et certains sites sont exemptés de la protection de sécurité.

**Proposition :** Certaines applications ne sont pas filtrées et certains sites sont exclus du filtre de sécurité.

Simplification sans modification intentionnelle de la fonction.

### 276. ui_security_exceptions_saving — Conserver

**Actuel :** Application des exceptions de sécurité…

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 277. ui_security_exceptions_invalid_saved — Reformulation proposée

**Actuel :** La liste enregistrée est invalide. Aucune exception de cette liste ne sera utilisée.

**Proposition :** Liste enregistrée invalide. Aucune de ses exceptions n’est utilisée.

Simplification sans modification intentionnelle de la fonction.

### 278. ui_security_exceptions_saved — Conserver

**Actuel :** Exceptions de sécurité enregistrées.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 279. ui_security_exceptions_failed — Conserver

**Actuel :** Modification non confirmée. Vérifiez les exceptions de sécurité.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 280. ui_security_exceptions_pending — Conserver

**Actuel :** Exceptions enregistrées, mais application non confirmée. Une actualisation des filtres peut rétablir la situation.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 281. ui_security_exceptions_write_failed — Conserver

**Actuel :** Enregistrement des exceptions non confirmé. Vérifiez la liste avant de réessayer.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 282. ui_pause_active — Intégration contextuelle

**Actuel :** Protection en pause

**Proposition :** Pépouz’ est en pause

Le titre notification et celui de l’accueil peuvent différer ; utiliser les ressources spécialisées.

### 283. ui_pause_resume_detail — Intégration contextuelle

**Actuel :** La protection reprend automatiquement après 5 minutes, si Android le permet.

**Proposition :** Votre protection est temporairement interrompue. Elle reprend automatiquement après 5 minutes si Android le permet.

Le sous-titre exact validé et la reprise automatique sont deux informations distinctes. Conserver la durée/conditions dans la fenêtre et si nécessaire sous la carte.

### 284. ui_resume_now — Décision validée

**Actuel :** Reprendre

**Proposition :** Réactiver la protection

Texte ou disposition validé par le propriétaire.

### 285. ui_stop_durable — Conserver

**Actuel :** Désactiver la protection

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 286. ui_stop_durable_detail — Décision validée

**Actuel :** Le filtrage restera arrêté jusqu’à votre prochaine activation. Android peut imposer un VPN permanent.

**Proposition :** Votre protection restera désactivée jusqu’à votre prochaine activation. Android peut imposer le maintien du VPN.

Texte ou disposition validé par le propriétaire.

### 287. ui_pause_lockdown — Intégration contextuelle

**Actuel :** Android impose le VPN. Modifiez le blocage hors VPN dans les réglages Android pour arrêter la protection.

**Proposition :** Android impose un VPN permanent avec blocage hors VPN. La protection ne peut pas être arrêtée dans cette configuration.

Ne jamais prescrire de désactiver le blocage hors VPN sans expliquer conséquence et consentement.

### 288. welcome_title — Conserver

**Actuel :** Bienvenue dans Pépouz’ !

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 289. welcome_message — Intégration contextuelle

**Actuel :** Profitez de votre téléphone plus sereinement. Pépouz’ réduit les publicités et les traqueurs indésirables et peut limiter l’accès aux sites dangereux connus lorsque la protection correspondante est disponible.\n\nGratuit, sans publicité intégrée, sans abonnement et sans compte.\n\nPour fonctionner, Pépouz’ utilise un VPN local. Android vous demandera votre accord séparément. Pépouz’ ne masque pas votre identité, ne bloque pas toutes les publicités et ne remplace pas un antivirus.

**Proposition :** Profitez de votre smartphone plus sereinement. Pépouz’ réduit les publicités indésirables, les traqueurs, et contribue à vous protéger des applications et sites malveillants.\n\n100 % gratuit, sans publicité intégrée, sans collecte de vos données, sans abonnement et sans compte.\n\nPour fonctionner, Pépouz’ utilise un VPN local. Android vous demandera votre autorisation.

Slogan à afficher séparément. Formulation utilisateur exacte conservée pour revue de précision ; absence de collecte par Pépouz’ ≠ aucun traitement DNS externe.

### 290. welcome_done — Intégration contextuelle

**Actuel :** C’est parti !

**Proposition :** Activer ma protection !

Activer ma protection ! seulement lors du vécu initial ; lorsqu’aide rouverte, utiliser Fermer. Appeler le parcours de consentement existant en sécurité.

### 291. welcome_reopen — Décision validée

**Actuel :** Comment fonctionne Pépouz’ ?

**Proposition :** Aide et présentation

Texte ou disposition validé par le propriétaire.

### 292. support_title — Décision validée

**Actuel :** Aide et assistance

**Proposition :** Assistance

Texte ou disposition validé par le propriétaire.

### 293. support_bug — Conserver

**Actuel :** Signaler un bug

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 294. support_suggestion — Conserver

**Actuel :** Suggérer une amélioration

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 295. support_bug_subject — Conserver

**Actuel :** Pépouz’ — Signalement d’un bug

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 296. support_suggestion_subject — Conserver

**Actuel :** Pépouz’ — Suggestion d’amélioration

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 297. support_bug_body — Conserver

**Actuel :** Bonjour,\n\nJe souhaite signaler un problème avec Pépouz’.\n\nDescription du problème :\n\nDans quelles circonstances apparaît-il ?\n\nVersion de Pépouz’ : %1$s\nVersion d’Android : %2$s\nModèle du téléphone : %3$s\n\nCordialement.

Conserver paramètres et/ou pluriels.

### 298. support_suggestion_body — Conserver

**Actuel :** Bonjour,\n\nVoici ma suggestion pour améliorer Pépouz’ :\n\n\nVersion de Pépouz’ : %1$s\n\nCordialement.

Conserver paramètres et/ou pluriels.

### 299. support_privacy — Reformulation proposée

**Actuel :** Votre application de messagerie ouvrira un brouillon modifiable. Aucun message ni rapport ne sera envoyé automatiquement.

**Proposition :** Un brouillon modifiable s’ouvrira dans votre messagerie. Aucun message ni rapport n’est envoyé automatiquement.

Simplification sans modification intentionnelle de la fonction.

### 300. support_no_mail — Conserver

**Actuel :** Aucune application de messagerie disponible. Vous pouvez copier le destinataire et le message.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 301. support_copy — Conserver

**Actuel :** Copier le message

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 302. support_copied — Conserver

**Actuel :** Message copié.

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 303. support_close — Conserver

**Actuel :** Fermer

Libellé, consigne ou retour d’état suffisamment clair ; aucune suppression proposée.

### 304. about_developer — Intégration contextuelle

**Actuel :** Développé par Le Dépanneur Numérique\nwww.ledepanneurnumerique.fr\npepouz.app@gmail.com\n© 2026 Le Dépanneur Numérique — Tous droits réservés.\nUtilisation commerciale de l’application interdite.

Identité, contact et droits propriétaires conservés ; conserver notice des tiers et distinction des restrictions.

### 305. about_test — Intégration contextuelle

**Actuel :** Version expérimentale : certaines protections et les mises à jour des filtres restent à qualifier.

Conserver la mention privée non redistribuable dans le candidat ; modifier le mécanisme source_overlay conjointement. Ne pas appeler 0.9.0 une version stable.

### 306. about_sources — Conserver

**Actuel :** Sources et licences

Conserver précision technique, identité, notice ou distinction de variante.

### 307. about_rights_scope — Conserver

**Actuel :** Les restrictions propres à Pépouz’ ne modifient pas les droits accordés par les licences des composants et listes de tiers, qui restent soumis à leurs licences respectives.

Conserver précision technique, identité, notice ou distinction de variante.

### 308. about_sources_intro — Conserver

**Actuel :** Pépouz’ utilise des composants libres et des listes de filtrage. Leur présence et leur activation dépendent de la version installée.

Conserver précision technique, identité, notice ou distinction de variante.

### 309. about_dns_providers — Intégration contextuelle

**Actuel :** Services DNS : Cloudflare (https://www.cloudflare.com/) et CleanBrowsing (https://cleanbrowsing.org/). CleanBrowsing Security est un service de secours gratuit susceptible de limiter les requêtes. Le mode de protection disponible dépend de la version installée. Aucun partenariat commercial revendiqué.

Noms, conditions, secours et absence d’affiliation conservés ; vérifier le profil effectif du candidat final.

### 310. about_adaway_source — Intégration contextuelle

**Actuel :** Corpus publicitaire de recette : AdAway, Kicelo, Dominik Schuermann et contributeurs. CC BY 3.0. Adaptation : normalisation et suppression des doublons, sans extension aux sous-domaines.\nhttps://github.com/AdAway/adaway.github.io\nhttps://creativecommons.org/licenses/by/3.0/

Conserver intégralement les noms, licence et URL ; notice incorporée et version réellement signée prioritaires.

### 311. about_no_adaway_notice — Conserver

**Actuel :** Aucune notice AdAway embarquée dans cette version.

Conserver précision technique, identité, notice ou distinction de variante.

### 312. about_notice_unavailable — Conserver

**Actuel :** La notice embarquée ne peut pas être lue.

Conserver précision technique, identité, notice ou distinction de variante.

### 313. about_components — Intégration contextuelle

**Actuel :** Composants natifs directs : smoltcp 0.13.1 et jni 0.21.1. Les dépendances et leurs licences exactes sont documentées dans les rapports de compilation. Cette présentation ne remplace pas les notices complètes des composants.

Versions et licences liées à la compilation réelle ; pas de réécriture automatique.

### 314. about_source_code — Conserver

**Actuel :** Dépôt du projet : https://github.com/aurelien8485838/Pepouze

Conserver précision technique, identité, notice ou distinction de variante.
