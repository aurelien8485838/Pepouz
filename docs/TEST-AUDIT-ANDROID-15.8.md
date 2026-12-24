# Recette physique du centre Audit & Diagnostic — 15.8b

Non exécutée à ce stade. Identifier APK/commit/SHA-256, API, ABI, appareil, version, réseau, état VPN et conditions thermiques. Ne joindre aucun domaine consulté ni donnée personnelle. Conserver les rapports après prévisualisation et consentement.

| Cas | Attendu |
|---|---|
| Campagne hors réseau puis consentement réseau explicite | 52 identifiants uniques et scopes attendus ; SKIP réseau sans consentement |
| Annulation à chaque phase, notamment avant publication | Aucun résultat partiel utilisé comme référence complète |
| Rotation pendant et après campagne | Pas de double worker ; contexte conservé pour résultats terminés |
| Arrêt processus puis reprise | Brouillon perdu signalé, consentement réseau non rétabli |
| Export TXT/JSON/CSV/ZIP/portable | Contenu conforme à aperçu ; ZIP et SHA-256 vérifiés ; aucune transmission implicite |
| Import v1/v2, fichier tronqué, doublon, >64 Kio | Rapprochement descriptif uniquement ; rejets explicites |
| Fournisseur SAF lent, erreur de lecture, pause/rotation | Interruption coopérative ; pas d'aperçu obsolète ; garde maintenue jusqu'à terminaison réelle |
| Fournisseur SAF écriture/fermeture en échec | Pas de succès ; avertissement fichier potentiellement incomplet |
| Tentatives concurrentes campagne/endurance/import/export | Pas de double opération incompatible |
| TalkBack, grandes polices, clair/sombre | Commandes lisibles et accessibles ; aucune information portée par couleur seule |
| Mesures repos/activité et endurance 24 h | PSS, latence DNS, reprise, batterie documentées selon AGENTS.md ; ne pas conclure sur mesures non comparables |

Un fournisseur bloqué peut ignorer l'interruption : aucune garantie de délai ou d'atomicité SAF. Reproduire sur fournisseur de test contrôlé, libérer le blocage, vérifier la reprise. Ne pas lancer un second worker pour masquer le premier. Statut de chaque cas : non exécuté jusqu'à preuve physique.
