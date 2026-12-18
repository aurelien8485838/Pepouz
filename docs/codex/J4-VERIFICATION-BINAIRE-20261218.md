# J4 — contrôle indépendant de livraison (18 décembre 2026)

Le vérificateur `scripts/verify-final-apk.py` est en lecture seule. Il contrôle un instantané de l'APK contre des valeurs attendues fournies indépendamment par le propriétaire : SHA-256 du fichier et du certificat, version stable et code de version, package `fr.bloquepub.app`. Il vérifie intégrité et quatre ABI, taille <5 Mio, signature v2/v3, alignement 16 Kio, attributs de sécurité, absence de composants de recette identifiés, empreintes des données Ads G3 et attribution, signature RSA, expiration et séquence. Le PSL doit être celui épinglé par la revue G3. Les pins G3 devront être revus lors d'une nouvelle génération. Le contrôle n'est pas une analyse exhaustive du DEX et ne prouve pas l'absence de toute vulnérabilité.

Exécution (Python 3.11+, SDK build-tools 35.0.0, OpenSSL disponible) :

```text
python scripts/verify-final-apk.py --apk chemin.apk --sdk chemin-sdk --psl public_suffix_list.dat --version VERSION_STABLE --version-code CODE --cert-sha256 EMPREINTE_CERTIFICAT --apk-sha256 EMPREINTE_APK --report rapport-nouveau.json
```

Les valeurs attendues ne doivent pas être déduites d'un APK non fiable. Un succès ne vaut ni admission opérationnelle ni autorisation de publication. Les clés privées ne sont jamais requises. La suite synthétique teste notamment paquet expérimental, mauvais signataire, sécurité manifeste, altération des données et composants de recette. Le contrôle complet devra être exécuté sur le véritable APK final signé (non disponible à ce stade). Les APK expérimentaux doivent être refusés.

CI656 verte : passage G2 vers G3 réussi sur émulateur, plancher 3 conservé et recul refusé (run 50248160047, job 154981525582). Restent : CI du candidat G3 privé, renouvellement sur téléphone, mesures PSS sur candidat allégé (CI616 : 75,62 Mio médiane arrière-plan contre objectif <50), comparaison batterie et endurance/reprise, configuration de production et revue propriétaire. Ne pas supprimer un mécanisme de protection pour atteindre une mesure ; ne pas assimiler benchmark hôte à gain physique. Aucune fusion, publication ou modification des verrous.
