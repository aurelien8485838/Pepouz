#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ads=$(realpath "${1:?raw advertising corpus required}")
cyber=$(realpath "${2:?raw cyber corpus required}")
psl=$(realpath "${3:?reviewed PSL required}")
psl_sha=${4:?reviewed PSL SHA-256 required}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# Only benchmark inputs, never publish, sign or approve. Preserve all deny entries,
# including suffix alerts; refuse unsupported rules and exceptions rather than dropping them.
python3 - "$ads" "$cyber" "$psl" "$psl_sha" "$work" <<'PY'
import sys, pathlib, importlib, json
sys.path.insert(0,'scripts')
p=importlib.import_module('prepare-advertising-candidate')
a,c,psl,digest,out=sys.argv[1:]; out=pathlib.Path(out)
rules=p.suffixes.load(psl,digest)
sha,ads,allow,unsupported=p.parse(a)
if allow or unsupported or not ads: raise SystemExit('Unsupported advertising benchmark semantics')
report,cyber=p.qualify.read_domains(c,max_domains=200000)
print(json.dumps({'advertising_source_sha256':sha,'cyber_source_sha256':report['sha256'],'psl_sha256':digest,'advertising_suffix_alerts':sum(p.suffixes.blocked(d.decode('ascii'),rules) for d in ads),'cyber_suffix_alerts':sum(p.suffixes.blocked(d.decode('ascii'),rules) for d in cyber),'approval':'not_assessed'},sort_keys=True),flush=True)
for name,domains in [('ads',ads),('cyber',cyber)]:
 (out/(name+'.txt')).write_bytes(b''.join(d+b'\n' for d in sorted(domains)))
PY
sha256sum "$work/ads.txt" "$work/cyber.txt"
src=app/src/main/java/fr/pepouz/app
javac --release 17 -d "$work" "$src/RuleParser.java" "$src/FilterIndex.java" "$src/SecurityDomainFeed.java" tests/RealHybridCapacityBenchmark.java
for heap in 48 64 80; do
 echo "heap=$heap MiB"
 /usr/bin/time -f 'max_rss_kib=%M exit=%x' java -Xms16m -Xmx${heap}m -XX:+UseSerialGC -cp "$work" fr.pepouz.app.RealHybridCapacityBenchmark "$work/ads.txt" "$work/cyber.txt"
done
