# Direction « Visage » — validée par le propriétaire le 22 décembre 2026

L’écran d’accueil devient le visage de Pépouz’ : fond plein écran, yeux, bouche et anneau issus de la mascotte officielle. Cette décision remplace, pour l’interface de l’application, la palette Céladon, les cartes à contour, les boutons à contour fin, la police système et le logotype complet sur l’accueil (V2.9). L’icône, le logotype de lancement, les notifications et les six expressions officielles restent inchangés.

| État | Expression | Fond clair |
|---|---|---|
| Actif | sourire | turquoise |
| Limité | yeux droits, bouche plate | orange |
| Incident | fâché | corail |
| Pause ou arrêt | endormi | bleu nuit |
| Activation, reconnexion | clin d’œil | turquoise pâle |
| Non confirmé | interrogatif | bleu pâle |

- Les pages secondaires montrent les yeux dans un bandeau de la couleur de l’état réel.
- Les deux protections s’activent aussi depuis Réglages, par interrupteur.
- Police Gabarito embarquée (400, 600, 700), licence SIL OFL 1.1 jointe dans `res/raw/gabarito_ofl.txt` et affichée dans Sources et licences.
- Inchangés : textes d’état validés, cibles tactiles de 48 dp au moins, contrastes 4,5:1, animations finies et désactivées en économie d’énergie.

## Version 2 — écrans et textes validés par le propriétaire le 22 décembre 2026

Cette version remplace les points contraires ci-dessus.

- **Une seule apparence claire** : thème sombre et réglage « Apparence » supprimés, assombrissement forcé d’Android refusé.
- **Icône, icônes de la barre du haut, notifications et écran de lancement** harmonisés avec le visage (icône C, validée le 23 décembre 2026 : bouclier souriant deux tons sur bleu nuit). Les fichiers approuvés sont figés dans `ressources-verrouillees.json`. L’ancienne identité reste archivée dans `docs/branding/V2.8`.
- **Pages** : Accueil, Activité, Réglages, puis Sites autorisés, Applications exclues, Sécurité du téléphone, Aide et contact, Soutenir Pépouz’, À propos. « Options de protection », « Outils avancés », l’export du bilan et les exceptions de sécurité sont supprimés.
- **Pause** en un geste : 5, 15, 30 minutes, 1 heure ou jusqu’à 8 h. Depuis la notification ou les réglages rapides : 15 minutes.
- **Pourboire** : ouverture du site du Dépanneur Numérique dans le navigateur. Aucun paiement, SDK ni identifiant dans l’application.
- **Animations** : clignement toutes les 5 secondes environ sur l’accueil protégé, changement d’expression et de couleur, feuilles glissantes. Toutes finies, arrêtées hors écran et désactivées en économie d’énergie.
- Animations ajoutées le 23 décembre 2026 : réveil puis sourire à l’activation, yeux qui se ferment à la pause (460 ms), barre d’Activité remplie une fois à l’ouverture.
- Aucune nouvelle permission. Deux composants : `QuickReceiver` (privé) et `QuickTile` (réservé au système).

Captures réelles validées par le propriétaire le 23 décembre 2026. Page des pourboires et du partage : https://www.ledepanneurnumerique.fr/pepouz/

## Audit de l’interface du 23 décembre 2026

- Changement d’état : les mots de la nouvelle page apparaissent en fondu sur un fond déjà lisible (320 ms), sans texte sombre sur fond sombre.
- « 0 blocage », « 1 blocage » : accord français exact, quelle que soit la langue du téléphone.
- Autorisations des applis : une information, sans « À vérifier » répété sur chaque ligne.
- Sites autorisés : ajouter ou retirer enregistre aussitôt.
- Sources et licences : une vraie page au lieu d’une fenêtre système.
- Grand texte et petit écran : aucun mot coupé ; les blocs passent l’un sous l’autre.
- Alignements : bouton du bas, chevrons et croix sur la même marge ; listes estompées au-dessus de la navigation.
- Nom affiché avec l’apostrophe typographique : Pépouz’.
- Contre-audit : bouton principal toujours visible au-dessus de la navigation ; bandeau pleine largeur sur tablette ; croix « Retirer » sur 48 dp ; espaces insécables devant « ? », « : » et dans « 1 heure ».
- Visage de panne : désolé et non plus fâché, à l’écran et dans la notification ; regard plus doux en protection limitée.
- Le clavier ne se rouvre jamais tout seul.

## Effets validés par le propriétaire, 0.9.8

- L’icône de lancement devient le visage (480 ms) ; le visage voyage entre l’accueil et le bandeau des autres pages (360 ms) ; l’anneau se vide pendant la pause ; une vibration légère confirme pause et reprise. Le regard qui suivait un toucher est retiré en 0.9.9, à la demande du propriétaire ; restent le clignement régulier et le clignement au toucher du visage.
- Tous finis et coupés par l’interrupteur « Animations et vibrations », par le réglage Android ou par l’économie d’énergie. Le temps de pause restant sur l’anneau est une information : il reste affiché.
- « Ce lien est-il sûr ? » ne répond jamais « sûr ».

## Choix validés par le propriétaire, 0.9.9

- Barre du bas : picto et texte ; plein si la page est ouverte, contour sinon.
- Activité : blocages du jour, sept barres, « Depuis l’installation ». Plus de détail de session.
- Réglages : Protection, Téléphone, Pépouz’. « Exceptions » réunit sites autorisés et applications exclues, déjà choisies en premier. « Mises à jour » est mise en valeur et lance la recherche.
- Visage : clignement irrégulier, réactions variées au toucher, rare regard de côté, calme après une minute ; les yeux ne suivent plus le doigt. En pause : endormi, avec trois petits « z ».
- « Ce lien est-il sûr ? » est retiré : cette règle remplace la ligne de la 0.9.8.
- Tout nouveau texte ou changement visible est soumis au propriétaire avant une version.
