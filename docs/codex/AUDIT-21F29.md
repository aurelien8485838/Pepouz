# 21f29 — Contrat proposé de distribution

Base 21f28, quatre SHA-256 conformes. HEAD distant de référence 9e0ab33e49e714443559ada06283daa04d117543, arbre bd0b87da793575fd884901f8eafb236006b33aba. Base locale synthétique 59cd194ccdb46dd5637002c02b346ce86f446bbe. Aucun push.

## Architecture proposée (à approuver avant exploitation)
- Deux URL HTTPS fixes, approuvées dans la configuration locale : manifeste canonique v1 et corps brut. Aucun endpoint réel configuré. Pas de redirection, paramètres de requête, compte utilisateur ou télémétrie applicative. L'hébergeur voit nécessairement les métadonnées réseau ; politique de conservation à vérifier.
- Acquisition du fournisseur sur poste de qualification, contrôle de licence, fraîcheur, PSL, empreinte et limites. Signature sur poste séparé hors ligne, clé privée chiffrée hors dépôt/CI/hébergement/APK. Seuls manifeste et corps signés sont transférés. Clé publique et empreinte approuvées séparément.
- Séquence strictement croissante, registre de publication local durable ; jamais réutiliser une séquence. Validité maximale restante de sept jours. Proposition : revue quotidienne, renouvellement avant expiration, cadence à valider selon couverture et moyens. Le signataire actuel conserve son plafond de 100 000 ; aucune autorisation de signature opérationnelle de la liste complète de 127 749 entrées.
- Hébergement statique : servir octets exacts, HTTP 200, sans compression ni redirection, Cache-Control no-store et Age absent ou zéro. Publier le corps puis le manifeste ; le couple peut être transitoirement incohérent, le client doit refuser ce couple et conserver le dernier état valide jusqu'à expiration. Préférer un basculement atomique de répertoire si le prestataire le permet ; ne pas prétendre à une transaction réseau entre deux GET. Vérifier depuis un client distinct après publication.
- Révocation d'urgence : ne jamais accepter une nouvelle clé fournie par le seul serveur ; arrêt des publications, procédure de récupération distincte à concevoir. Aucun mécanisme de révocation nouveau dans ce lot.

## Outil
`verify-security-distribution.py` contrôle hors ligne les octets du couple, la syntaxe canonique, le fournisseur, le plancher fourni, l'expiration, la taille et SHA-256, l'empreinte approuvée de la clé PEM publique, le modulus RSA et la signature OpenSSL. Il ne signe ni ne publie. Il ne remplace ni la qualification PSL ni l'analyse de domaines, ni la vérification Java, ni la provenance du référentiel. Le plancher et l'heure sont des entrées locales ; aucun registre durable créé. Les fichiers doivent être revérifiés après transfert pour éviter les modifications ultérieures.

## Validation
Un test unittest avec deux acceptations et treize cas de refus synthétiques. Contrôles branding et supply-chain réussis. Aucun serveur contacté, aucune clé permanente, aucun changement Android, aucune compilation Android ni suite JVM générale. Architecture et cadence proposées, non validées par le PO. Prochain : protocole de révocation/récupération et choix du service de distribution. Publication verrouillée.
