# Pépouz’ — 19m / 8m : transitions natives ciblées

Base 19l SHA-256 `d51c57830155cf22739808fff04dd7e1ca253e8874965c6bc80759c712808619`, trois empreintes vérifiées. HEAD local synthétique `500a80a213b3fba8c70a4265b0ca1869a4df409f` (440 fichiers). Distant non revérifié, aucun push.

## Modifications
- `UiMotion.java` : animation du nouveau pictogramme de 90 % à 100 % d’opacité sur 240 ms nominales ; navigation entrante par déplacement vertical de 4 dp sur 220 ms nominales, sans diminuer le contraste des textes. Interpolation décélérée. Aucun ancien pictogramme maintenu pendant un incident, aucune boucle, temporisation ajoutée ou dépendance. Vérification des animations système, de l’économie d’énergie, de la visibilité et de l’attachement avant démarrage. Durées effectives soumises au facteur Android. Les changements de paramètres système en cours de transition ne sont pas surveillés ; pas de listener permanent.
- `MainActivity.java` : remplacement immédiat des deux emblèmes lors d’un changement réel de ressource ; seule la carte visible est animée, aucun démarrage animé à la première affectation. Annulation et normalisation avant masquage d’un onglet, nouvelle expression ou pause de l’activité. Les libellés, états techniques et commandes restent immédiats. Aucun changement de moteur, collecte, permission, dépendance, version ou branding verrouillé.
- `scripts/test-ui-policy.py` : deux nouveaux tests statiques couvrant durées, garde système, annulation, sélection et ordre de remplacement. Pas de simulation du moteur de rendu Android.

## Validation
14 suites Python, 245 tests dont 85 UI et 34 confidentialité, code 0 ; contrôle branding et supply-chain réussis ; suite JVM complète code 0. Le JVM hôte ne compile pas les activités ni UiMotion Android. SDK/Gradle/ADB/Cargo non trouvés dans le PATH ; aucune compilation Android/Rust/Lint ni mesure de rendu, mémoire ou batterie. Contrôler sur appareil : passages actif/incident, changement rapide, retour et rotation, arrière-plan, animations désactivées, économie d’énergie, grandes polices et TalkBack. Les ondulations natives et progressions réelles existantes sont conservées. Les animations de sections, dialogues et autres micro-interactions restent à évaluer ; ce lot n’est pas une validation complète de l’atelier 6. Les 40 choix de l’atelier 7 restent non explicitement confirmés.

Prochain : 8n accessibilité et vérifications des micro-interactions restantes en 8o. Version 1.9.6/35, publication verrouillée, patch global différé.
