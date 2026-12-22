## Identité officielle — décision du propriétaire du 16 décembre 2026

Pépouz’ est développée par Le Dépanneur Numérique (https://www.ledepanneurnumerique.fr). L’unique adresse de contact de l’application est pepouz.app@gmail.com, notamment pour l’assistance et le signalement de bugs. © 2026 Le Dépanneur Numérique — Tous droits réservés. Utilisation commerciale de l’application interdite pour les droits propres à Pépouz’. Préserver intégralement les droits accordés par les licences des composants et corpus tiers ; aucune restriction additionnelle sur leur réutilisation autorisée. Ces mentions doivent être cohérentes dans l’interface et les futurs supports de distribution. Elles ne constituent pas une autorisation de publication.

> **Priorité V1.3 (9 décembre 2026)** : lire `docs/codex/AVENANT-PO-V1.3.md`. J2 technique clos sur CI193 ; J3 porte les obligations opérationnelles restantes. Deux résolveurs Security indépendants obligatoires ; liste Security locale facultative. Aucune admission publique implicite.

> **Priorité V1.2 (8 décembre 2026)** : lire `docs/codex/AVENANT-PO-V1.2.md` avant toute tâche. Les dispositions incompatibles ci-dessous sont historiques.

> **Avenant PO V1.1 prioritaire (7 décembre 2026)** : lire `docs/codex/REFERENTIEL-V1.1/` (cahier des charges, mandat, feuille de route et matrices). Les portes antérieures sont historiques ; les exigences finales restent inchangées hors arbitrage simplicité antérieur.

> **Interface Visage V2 (22 décembre 2026)** : `docs/branding/V3-VISAGE/DECISION.md` prévaut sur les mentions Branding V2.8, thème sombre et arrêt en « avancé » ci-dessous.

# Pépouz' — consignes permanentes pour Codex

## Cahier des charges maître V1.0 — validé par le PO le 6 décembre 2026
Lire en priorité `docs/codex/CAHIER-DES-CHARGES-V1.0.md` et `docs/codex/CONFORMITE-V1.0.tsv` (94 décisions + 18 arbitrages, ces derniers prévalent). Quatre jalons opérationnels de `docs/codex/FEUILLE-DE-ROUTE.md`, pas de micro-lots artificiels. Les décisions antérieures incompatibles sont historiques. Complexité dans le moteur, jamais dans l'expérience utilisateur : installer, autoriser, oublier ; deux protections par défaut, service automatique, listes signées et renouvelées automatiquement, interface épurée avec compteur local et commande contextuelle, texte standard Android et agrandissement système respecté, cibles tactiles ≥48 dp, pause 5 min et arrêt durable confirmé en avancé. Aucun nouvel élément non validé, aucune publication sans autorisation explicite. Protection réseau préventive uniquement, pas d'antivirus APK ni promesse absolue.

## Extension moteur hybride — accord PO du 6 décembre 2026
Lire `docs/codex/EXTENSION-MOTEUR-HYBRIDE.md` avec le cahier des charges maître. Cinq couches : sources signées, règles génériques sûres/suffixes, analyse des alias DNS, résolveurs spécialisés qualifiés et heuristiques locales évaluées. Pas de blocage heuristique arbitraire, d'historique, de nouvelle permission, de changement de fournisseur non qualifié ni d'ajout de complexité UI. Ne pas traiter une réponse négative amont comme un blocage local. Conserver les quatre jalons et les écarts V1.0 non résolus.

## Arbitrage PO du 7 décembre 2026 (prioritaire)
Lire `docs/codex/ARBITRAGE-PO-2026-12-07-SIMPLICITE.md`. Aucun rapport de panne automatique ni infrastructure associée ; batterie embarquée réservée au développement et à la recette, à retirer de l’APK final. Tests historiques hors APK conservés.

## Avant toute tâche
Lire le cahier des charges maître V1.0, `docs/codex/ETAT.md`, `docs/codex/FEUILLE-DE-ROUTE.md` et, selon le sujet, `docs/codex/HISTORIQUE.md`, les AUDIT-*.md et VALIDATION.md. Vérifier git status, branche, HEAD et état réel du distant avant modification. Le code et les preuves CI priment sur les résumés historiques. Signaler toute divergence. Répondre en français.

## Contraintes non négociables
- APK Android unique, universel (arm64-v8a, armeabi-v7a, x86, x86_64), package fr.bloquepub.app, dépôt aurelien8485838/Pepouze. Gratuit, sans root, compte, télémétrie générale, Google Play obligatoire ou dépendance à Codex à l'exécution.
- Java Android natif et Rust/smoltcp/JNI ; minSdk 26. Conserver IPv4/IPv6, UDP/TCP, filtrage exact par suffixe et exceptions indépendantes par couche, priorité sécurité en cas de chevauchement, repli UDP visible. Ne pas introduire de contournement non filtré. Pas de MITM HTTPS ni promesse de blocage total ou anonymat.
- Préserver identité officielle Pépouz' Branding V2.8, ressources vectorielles verrouillées, accent aigu et apostrophe #14B8A6, slogan Naviguez l’esprit tranquille., palettes officielles clair/sombre et accessibilité ; voir docs/branding/V2.8/INTEGRATION.md. Les identifiants techniques historiques sont conservés.
- Textes visibles : simples, brefs, clairs, adaptés à un néophyte (mandat PO). Vouvoiement, verbes explicites, une idée par phrase, termes techniques expliqués ou réservés aux détails. Ne jamais raccourcir au détriment des limites, du consentement ou des conséquences d’une action.
- Diagnostics et endurance locaux, consentement aux tests réseau, aucun journal de domaines/adresses, aucune transmission automatique de rapports de panne ni de télémétrie (arbitrage PO du 7 décembre 2026). Pas de nouvelles permissions/dépendances sans justification et accord. Ne jamais afficher secrets ou clés.
- Publication officielle verrouillée (`if: ${{ false }}`) jusqu'à autorisation explicite. Ne pas fusionner, pousser, publier, modifier secrets ou paramètres distants sans accord. Pas de force-push, reset destructif ou écrasement du travail utilisateur.

## Méthode de développement
Une version à la fois, changement minimal et justifié. Auditer d'abord la CI du commit exact : logs, assertions, RustSec, Lint XML, 4 ABI, signature, alignement, SHA-256 et poids réel. Ne pas contourner des contrôles pour rendre la CI verte. Vérifier les dépendances et actions via sources officielles, SHA complets et versions verrouillées. Pas de réassemblage IP non borné. Préserver les tests historiques et ajouter des régressions ciblées.

## Tests et livrables
Depuis la racine (Bash, Java 17+, Python 3.11+) :
- `bash scripts/test.sh`
- `python3 scripts/test-ci-checks.py`
- `python3 scripts/check-branding.py`
- `python3 scripts/test-supply-chain.py`
- `python3 scripts/check-supply-chain.py`
- Si disponibles, Rust/Cargo, SDK/NDK et Gradle selon `.github/workflows/android.yml` : tests --locked, JNI, build/Lint, cargo-audit, alignement et signature. Vérifier les versions réellement installées. Ne pas affirmer qu'un test absent a réussi.
- Vérifier `git diff --check`. Ajouter AUDIT-version.md et tests/protocole appropriés. Mettre à jour ETAT.md avec commit, preuves, limites, prochain jalon. Respecter versionName/versionCode et compatibilité d'installation.
- Fournir diff/patch Git et ZIP source sans .git, secrets, caches, artefacts de compilation ; vérifier application du patch sur base propre et intégrité ZIP. Ne pas fabriquer de lien APK ; extraire l'artefact CI réel si accessible. Laisser l'utilisateur valider les changements.

## Critères et limites
**Arbitrage PO du 18 décembre 2026 :** admission mémoire V1 au téléphone de recette : médianes <100 Mio en activité et <75 Mio en arrière-plan, sans dérive ni réduction de protection ; 80/50 Mio restent objectifs à terme. Les autres exigences et l’endurance restent inchangées ; aucune autorisation de publication. Voir `docs/codex/J4-CANDIDAT-PRIVE-20261218.md`.
Objectifs historiques A18 : APK <5 Mio, PSS repos <50 Mio, activité <80 Mio, surcoût DNS médian <50 ms, reprise <10 s (repère historique à mesurer, pas nouvelle condition PO), écart batterie <2 points/24 h dans conditions comparables. Les tests synthétiques/JVM et CI ne prouvent pas le passage TUN réel ni les gains Android. Documenter les conditions, anomalies et mesures manquantes. La sécurité totale n'est pas garantie. Les rapports physiques restent des preuves distinctes.
