# Audit 21f130 — J2 : qualification du secours H4

Base ZIP 21f129 et deux autres livrables SHA-256 conformes ; dépôt Git local temporaire recréé depuis ZIP, pas de nouvelle vérification distante. Référentiel V1.1 inchangé. La dernière acquisition opérateur 21f129 reste une preuve distincte. CleanBrowsing Security Filter est uniquement un candidat de laboratoire, URL documentée par https://cleanbrowsing.org/support/troubleshooting/firewall-dns-requirements . L'indépendance effective, la confidentialité, la couverture et les conditions du fournisseur restent à qualifier. Les profils actifs et historiques sont inchangés. Net.exchangeDns devient accessible au package pour réutiliser exactement le transport HTTPS de production dans le probe hôte. Aucune nouvelle permission ni dépendance. Six requêtes supplémentaires sur les trois noms de démonstration fixes, IPv4/IPv6 ; aucun verdict de protection fondé sur la seule réponse. La campagne globale alloue 420 secondes au probe (30 requêtes). Aucune nouvelle collecte de domaines utilisateurs.

## Contrôles
Compilation ciblée Java --release 17 (JDK 21) : deux premières commandes manuelles incomplètes en dépendances de test, corrigées ; exécution finale DnsProviderQualificationTest 67 assertions et DnsProfileTest 89 assertions réussies. Validation outil 8/8, CI 15/15, branding conforme, supply-chain 9/9 et contrôle sources conforme. Probe réseau compilé, code 1, 30 UnknownHostException dont 6 CleanBrowsing ; aucune preuve de disponibilité ni de filtrage obtenue. Pas de nouvelle exécution JVM complète, Pépouz’ Filter Lab complet, compilation Android ni test physique. J2 ouvert. Aucun push, déploiement, publication, dépense ou signature officielle.

## Essai opérateur ciblé
Dans le ZIP 21f130 extrait, Git Bash depuis PowerShell :
`& "$env:ProgramFiles\Git\bin\bash.exe" scripts/probe-dns-providers.sh --consent-public-tests --edns | Out-File "$HOME\Downloads\Pepouz-H4-21f130.tsv" -Encoding utf8`
Transmettre le TSV même si le code retour est non nul. Aucun téléchargement de listes, aucune installation, aucun changement de DNS système.
