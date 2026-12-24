> Historique V2 : le référentiel actif est [Branding officiel V2.8](V2.8/INTEGRATION.md). Les anciennes instructions de copie ne doivent pas être appliquées au projet courant.

# Pépouz’ — kit de marque V2 / candidat publication

Commencer par CHARTE-V2.pdf, puis 11-validation/CHECKLIST.md. Le kit remplace la V1 : ne pas mélanger les logos ni les palettes.

## Intégration Android
Copier `02-android/res` dans `app/src/main/res` après résolution des collisions de noms. Déclarer `android:icon="@mipmap/ic_launcher"` et `android:roundIcon="@mipmap/ic_launcher_round"` dans le manifeste. Utiliser `ic_pepouz_notification` pour les notifications. Les pictogrammes UI utilisent `@color/pepouz_onsurface` avec variante nuit ; sous Compose utiliser aussi `Icon(..., tint = MaterialTheme.colorScheme.onSurface)`.
Les couches adaptatives sont 108 dp avec version monochrome API 33. Vérifier les masques et l’aperçu Android Studio. Les snippets Kotlin dans 08-compose nécessitent Material 3 et les dépendances Compose du projet ; adapter le package et remplacer les textes de démonstration par stringResource. Aucun moteur de blocage n’est fourni. Le thème n’active pas les couleurs dynamiques par défaut pour conserver la marque.

## Fichiers
01 logos SVG/PNG ; 02 ressources Android ; 03 pictogrammes ; 04 références historiques (non contractuelles) ; 05 tokens et textes ; 06 illustrations ; 07 web ; 08 Compose ; 09 maquettes SVG/PNG ; 10 publication ; 11 validation.

Les maquettes sont des sources vectorielles éditables, pas des fichiers Figma natifs ni des captures d'une application réelle. Les textes et statistiques sont fictifs. Ne publier que les captures de l'application finale, et uniquement les fonctions réellement disponibles. Les visuels promotionnels sont à valider avant diffusion. Aucun fichier de police n’est distribué : logo dessiné en tracés, interface prévue avec la police système Android.
