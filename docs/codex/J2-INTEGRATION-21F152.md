# Recette J2 — intégration proposée (historique 21f152)

Pour la candidate suivante, utiliser uniquement le patch cumulatif correspondant à son identifiant ; voir `AUDIT-21F153.md` et `J2-INTEGRATION-21F153.md`.

Base distante contrôlée en lecture seule : `446d920c16ceae4096880e4f516350065fdab3fe`, CI 75 réussie (historique uniquement). Branche de recette proposée `codex/jalon-2-recette`, explicitement ajoutée au déclencheur push, sans changer le verrou release ni les permissions. Aucun push autorisé implicitement. Après accord du PO, depuis le dépôt local et avec le patch cumulatif 21f152 téléchargé :

```powershell
git fetch origin
if ($LASTEXITCODE -ne 0) { throw 'fetch' }
if (git status --porcelain) { throw 'Arbre local non propre' }
$base = git rev-parse origin/codex/jalon-1-21f119
if ($base -ne '446d920c16ceae4096880e4f516350065fdab3fe') { throw 'Base distante différente' }
git switch -c codex/jalon-2-recette $base
if ($LASTEXITCODE -ne 0) { throw 'Branche non créée ; examiner sans écraser' }
$patch = "$HOME\Downloads\Pepouz-21f152-cumulatif-446d920c.patch"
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
