# 21f102 — raccordement collecte/cycle
J1 ouvert, base officielle 21f73 inchangée. Candidate précédente 21f101, archive sans historique Git ; commit local temporaire exclusivement pour diff. Aucun accès réseau réel, push, signature officielle ou publication.

collect_cycle.py réserve le créneau via cycle.run avant toute collecte, impose quota persistant et autorisation explicite, vérifie la famille de chaque source, refuse la préparation si une collecte obligatoire échoue ou reste en quarantaine. Le timestamp de production est celui de la fin de collecte. Le moteur de confiance et la porte qualité restent inchangés. Le mode historique offline reste disponible.

Tests : 9 nouveaux tests ciblés, 261 tests Pépouz’ Filter Lab réussis (transport et producteur simulés dans les 9 nouveaux tests ; recette synthétique RSA historique réelle). Quatre commandes Python AGENTS code 0. JVM interrompue sans code final. Pas de build Android, CI distante, RustSec, recette physique ou vérification distante dans cette intervention.

Limites : sélection explicite, quota commun nécessaire, revue manuelle des changements, réévaluation des preuves et corpus réels indispensables ; la collecte ne renouvelle aucune preuve automatiquement. Pas de verrou global entre CLI historiques et nouveau cycle ; pas de garantie contre une modification concurrente après collecte, le moteur de production réévalue son snapshot. Planificateur externe non déployé. Aucun statut contractuel relevé. FL021, FL071, FL072, FL080 preuves partielles.
