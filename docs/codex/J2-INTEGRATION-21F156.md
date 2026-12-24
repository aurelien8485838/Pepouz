# Recette J2 — intégration proposée 21f156

Base distante contrôlée en lecture seule : `446d920c16ceae4096880e4f516350065fdab3fe`, CI 75 réussie (historique uniquement). Branche de recette proposée `codex/jalon-2-recette`, explicitement ajoutée au déclencheur push, sans changer le verrou release ni les permissions. Aucun push autorisé implicitement. Après accord du PO, depuis le dépôt local et avec le patch cumulatif 21f156 téléchargé :

```powershell
git fetch origin
if ($LASTEXITCODE -ne 0) { throw 'fetch' }
if (git status --porcelain) { throw 'Arbre local non propre' }
$base = git rev-parse origin/codex/jalon-1-21f119
if ($base -ne '446d920c16ceae4096880e4f516350065fdab3fe') { throw 'Base distante différente' }
git switch -c codex/jalon-2-recette $base
if ($LASTEXITCODE -ne 0) { throw 'Branche non créée ; examiner sans écraser' }
$patch = "$HOME\Downloads\Pepouz-21f156-cumulatif-446d920c.patch"
git apply --check $patch
if ($LASTEXITCODE -ne 0) { throw 'Patch incompatible' }
git apply $patch
if ($LASTEXITCODE -ne 0) { throw 'Application échouée' }
git diff --check
if ($LASTEXITCODE -ne 0) { throw 'Diff invalide' }
git status --short
# Examiner les modifications avant commit et autorisation explicite de push.
```

Ne pas cumuler les patches intermédiaires avec ce patch. Comparer les empreintes des téléchargements au manifeste. Après intégration autorisée, vérifier CI du SHA exact, artefacts APK, 4 ABI, RustSec, Lint, signature de recette, alignement, empreinte et taille. Exécuter séparément la recette Windows native et les preuves réseau avec consentement. Aucune clôture de J2 sans qualification réelle des sources, corpus, H4/H5 et continuité opérationnelle. Le nom de branche est une proposition technique, non une nouvelle exigence.

## Recette Windows Debug
Après récupération et vérification des quatre ABI construites pour le SHA exact, disposer de JDK 17, Gradle 8.14.8, Python 3.11+ et Android SDK 35 / Build Tools 35.0.0. Configurer `ANDROID_HOME` ou `ANDROID_SDK_ROOT`. Ne pas utiliser un environnement contenant les variables de signature officielle. Exécuter `powershell -NoProfile -File .\scripts\build-windows.ps1` depuis le dépôt. Conserver la sortie et le SHA-256. Aucune installation automatique ni publication. Un échec est bloquant pour cette recette ; ne pas ignorer les contrôles. Cette procédure n'a pas encore été exécutée sous Windows natif.

## Contrôle obligatoire de la CI
La branche de recette déclenche désormais aussi le job `android-build` (correction 21f154). Un workflow vert ne suffit pas : vérifier que ce job a effectivement été exécuté et terminé avec succès, ainsi que les quatre jobs natifs, host-test, dependency-audit et license-evidence. Exiger les artefacts APK et rapports du même SHA ; le job release doit rester ignoré. Une compilation sautée ne valide pas J2.

## Porte de sécurité 21f155
Le job de compilation attend également RustSec et la collecte de preuves de licences. L’artefact APK n’est téléversé qu’après les deux contrôles Maven bloquants. Un job sauté ou un artefact absent ne valide pas la recette.

## Contrôle APK 21f156
Le vérificateur refuse avant CRC un APK de taille hors budget, un nombre d’entrées supérieur à 10 000 ou un volume décompressé déclaré supérieur à 128 Mio. Ces deux derniers plafonds sont des choix de protection de l’outil hôte.
