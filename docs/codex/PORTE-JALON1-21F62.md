# Porte de clôture J1 — état et arbitrages regroupés

Jalon 1/4, chantier 5/5. Aucun passage automatique au jalon 2. Les statuts E/M ne sont pas levés par simulation. Le présent registre est une synthèse des obstacles, pas un contre-audit individuel complet des 112 exigences.

| Groupe | Références | Situation | Action et preuve de sortie |
|---|---|---|---|
| Corpus | Q10 Q18 Q41 A13 | Sources et droits/PSL non qualifiés ; CERT dépasse le plafond 100 000 après compression ; ne pas tronquer | Obtenir corpus récents et licences, revue sémantique et PSL indépendant, tailles conformes, empreintes et décision d’admission |
| Distribution | Q39 Q45 Q41 A13 | APPROVED=null ; maintenance simulée uniquement | Choisir opérateur et hébergement HTTPS statique, deux clés distinctes conservées hors ligne, quatre routes, seeds signés et frais, renouvellement automatique, expiration/révocation et plancher prouvés ; suivre ACTIVATION-FILTRES-SIGNES.md |
| Rapports | Q78 A06 A07 | Politique/transport candidats, pas de capture, consentement UI ni collecteur opérationnel | Arbitrer retrait interprocessus/consentement, capture minimale robuste, consentement effectif, serveur et purge vérifiée ≤30 j, journalisation minimisée, échec de révocation fail-closed ; suivre RAPPORTS-PANNE.md |
| DNS H4 | extension | Profils candidats, qualification historique réseau bloquée | Qualifier juridiction, politique, fiabilité, IPv4/IPv6, confidentialité, latence, repli borné sans fournisseur non qualifié ; ne pas activer avant preuves |
| H5 | extension | Analyse lexicale descriptive, pas de verdict | Corpus étiquetés indépendants, faux positifs/sensibilité et critères validés ; ne pas activer de blocage insuffisamment évalué |
| APK | Q91 J1.11 | Politique de remise locale testée, canal officiel absent | Fixer canal HTTPS officiel, métadonnées et validation du signer ; pas de publication réelle sans autorisation |
| Local | J1.02 J1.06 J1.07 J1.09 J1.12 | Persistance et intégration renforcées ; autres écarts M à contre-auditer | Revoir individuellement 112 décisions, migration et échecs, contrôler preuves hôte et séparer précisément les recettes J2/J3 |

## Arbitrages PO recommandés
1. Autoriser la préparation/qualification d’un hébergement statique à coût minimal (pas sa publication), préciser si un domaine/serveur existant peut être utilisé, ou autoriser une proposition d’hébergeur dédié. La signature hors ligne exige un opérateur et une procédure de continuité ; les clés privées ne doivent jamais être transmises ici.
2. Autoriser une infrastructure distincte de réception des rapports minimisés avec purge automatique à 30 jours et contrôle des journaux, sans consentement implicite ; décider si hébergement mutualisé déjà disponible. Un simple site statique ne peut pas recevoir/purger les rapports à lui seul. Aucun rapport réel avant qualification.
3. Choisir le canal APK officiel : domaine dédié ou canal GitHub Releases explicitement autorisé, avec manifeste et intégrité ; ne pas confondre choix du canal et autorisation de publier.

Aucun prix réel vérifié dans ce tour ; pas de promesse de gratuité infrastructure sans vérification. Les trois décisions peuvent être prises ensemble ; elles ne suffisent pas à elles seules à lever les écarts. La qualification des sources et profils doit être conduite sur preuves, sans présumer une licence ou une performance.
