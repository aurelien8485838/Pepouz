# Lot 19h / 8h — Protection
Base 19g : archive, audit et journal SHA-256 conformes. Git local créé sur extraction propre ; distant non revérifié dans ce lot. Aucun push. Version 1.9.6/35.

## Delta
- MainActivity : cartes distinctes cyberprotection, bilan Android, exceptions ; avertissement exceptions avant les modules ; limites et paramètres VPN dans une section repliable. Ouverture des paramètres avec retour d’erreur si indisponibles.
- Confirmation de pause partagée par Accueil et Protection : annuler ne commande rien ; confirmation vérifie à nouveau écran, cycle de vie et activité/récupération. Ne démarre jamais le VPN à la place d’un arrêt devenu obsolète.
- Explication du VPN local avant la demande native uniquement lorsque l’autorisation est nécessaire ; nouvelle vérification au clic Continuer, consentement Android conservé. Résultat positif ne démarre pas une seconde fois un service déjà actif/récupérant.
- strings.xml : dix ressources nouvelles ; ressources existantes non modifiées. Aucune modification du moteur, des permissions, des dépendances ou des 29 ressources officielles.
- test-ui-policy.py : deux tests statiques ajoutés ; ancienne assertion de présence des actions adaptée à leurs conteneurs réels, sans suppression des actions contrôlées.

## Validation
Toutes les suites Python test-*.py, branding, supply-chain et suite JVM complète : code retour 0 ; 73 tests UI statiques inclus. XML parsés. Voir journal externe. Pas de compilation Android/Rust, Lint, TalkBack ni test physique ; pas de nouvelle CI. Les tests statiques ne démontrent pas le comportement des dialogues Android.

## Recette restante
Vérifier sur téléphone l’annulation de la pause, le changement d’état pendant la confirmation, le refus/acceptation de l’autorisation native, le retour de l’écran système, le démarrage déjà autorisé, la rotation, les réglages VPN indisponibles, les exceptions en attente et les deux thèmes. Le volet VPN repliable revient fermé après recréation, choix d’implémentation. L’éditeur d’exceptions reste l’éditeur historique borné ; pas de nouvelle liste individuelle avec suppression ni historique. Les 40 choix atelier 7 ne sont pas explicitement validés. Prochain : 8i Activité, distinction absence de session/zéro réel et accès aux tests. Publication verrouillée, patch global différé.
