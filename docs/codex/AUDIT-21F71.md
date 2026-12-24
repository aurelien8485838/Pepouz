# Audit 21f71

21f71 : acquisition externe 5/5 empreintes et tailles conformes ; H4 non exécuté (java_or_probe_missing). Convertisseur hosts explicite, 10 tests dont 10 080 décisions synthétiques historiques. AdAway + 22 règles intégrées : 6 548 domaines uniques avant compression, 4 060 après, 81 114 octets, zéro alerte PSL ; extension de la sémantique hosts exacte vers suffixes à valider, droits/provenance et couverture historique distante non qualifiés. AdGuard incompatible en l’état (955 lignes non prises en charge, 2 alertes PSL, 2 exceptions partielles, 199 611 candidats). Aucun corpus admis ni signé ; J1 ouvert, P59/M37/E9/V7. Aucun push ni publication.

Les deux lignes localhost sont comptabilisées explicitement. Les correspondances hosts ne sont pas équivalentes à un blocage de sous-domaines ; aucune activation. La qualification Java historique est synthétique et ne démontre pas la couverture réelle. Pas de compilation Android ni CI distante.
