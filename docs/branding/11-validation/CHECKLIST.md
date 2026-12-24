# Feu vert commercial — contrôles avant mise en ligne

## Marque
- [ ] Recherche d’antériorité Pépouz’ / Pépouz’ et variantes (INPI, EUIPO, domaines et boutiques) ; avis juridique si nécessaire.
- [ ] Valider le dessin final avec le propriétaire de la marque ; conserver les sources et les justificatifs de droits.

## Android
- [ ] Compiler avec le SDK et les dépendances du projet ; tester sur appareils et émulateurs API min, 26, 33 et versions récentes.
- [ ] Vérifier icônes sous masques rond, squircle, carré et monochrome ; notification en clair/sombre.
- [ ] Tester TalkBack, agrandissement du texte, contraste, cibles 48 dp, orientation et petits écrans.
- [ ] Valider fonctionnement réel, consommation, erreurs, exclusions, pause et reprise ; ne pas assimiler requêtes DNS et nombre de pubs.

## Diffusion
- [ ] Vérifier l’éligibilité de la méthode de blocage à Google Play (notamment VpnService et interférence avec d’autres apps). Aucun accord de Google présumé.
- [ ] Remplacer les maquettes promotionnelles par des captures réelles, retirer chiffres fictifs et vérifier métadonnées.
- [ ] Rédiger politique de confidentialité à partir des flux effectifs ; compléter Data safety, consentement et coordonnées support.
- [ ] Vérifier la fiche et les textes au moment du dépôt.

Références :
- https://developer.android.com/develop/ui/compose/system/icon_design_adaptive
- https://support.google.com/googleplay/android-developer/answer/9866151
- https://support.google.com/googleplay/android-developer/answer/12564964
- https://support.google.com/googleplay/android-developer/answer/18265346
