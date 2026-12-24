# J2 — recette multi-cycle avec interruption de processus

Base : 1c0cf582428e0b7452a143e8bb791f95ce2d45e2, CI80 : huit jobs obligatoires réussis, release ignorée.

Ajout d'un test d'intégration hors réseau : 48 heures d'horloge virtuelle, processus Python distinct terminé par os._exit(73) après réservation persistante, contrôle SQLite, interdiction d'export, conservation du dernier candidat, indépendance Ads, abandon explicite après constat de fin du processus, reprise aux créneaux suivants et contrôle final des empreintes. Attendus : huit cycles Security réussis, un abandonné, trois Ads réussis. Aucun changement de code de production. Les données sont synthétiques et non signées ; aucun résultat d'efficacité ni de cadence en temps réel n'est déduit.

Résultat du nouveau test et CI à confirmer sur le commit exact. Aucun fournisseur admis, aucune publication.
