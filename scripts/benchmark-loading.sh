#!/usr/bin/env bash
# Linux/JDK 17; pass a checkout of the exact 1.5.1 baseline.
set -euo pipefail
cd "$(dirname "$0")/.."
old=$(cd "${1:?Usage: benchmark-loading.sh /path/to/1.5.1}" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java/fr/pepouz/app
python3 - "$work/list.txt" <<'PY'
import sys
with open(sys.argv[1], 'w', encoding='ascii') as f:
    for i in range(198577): f.write(f'||tracker{i}.example.net^\n')
    for i in range(11): f.write(f'@@||safe.tracker{i}.example.net^\n')
PY
mkdir "$work/old" "$work/new"
cat > "$work/LoadingPath.java" <<'JAVA'
package fr.pepouz.app;
import java.io.*;import java.util.*;
final class LoadingPath {
    static FilterIndex build(File input)throws IOException {
        byte[] raw=Net.read(new FileInputStream(input),RuleParser.MAX_BYTES);
        RuleParser.Parsed p=RuleParser.downloaded(new ByteArrayInputStream(raw));
        FilterIndex f=new FilterIndex(new HashSet<>(p.deny),new HashSet<>(p.allow));
        // Keep the byte array live through the build and simulated atomic write.
        try(OutputStream out=new FileOutputStream(new File(input.getParentFile(),"published.txt"))){out.write(raw);}
        return f;
    }
}
JAVA
javac --release 17 -encoding UTF-8 -d "$work/old" "$old/$src/"{RuleParser,FilterIndex,Net,Dns}.java "$work/LoadingPath.java" tests/LoadingMemoryBenchmark.java
cat > "$work/LoadingPath.java" <<'JAVA'
package fr.pepouz.app;
import java.io.*;
final class LoadingPath {
    static FilterIndex build(File input)throws IOException {
        try(RuleStaging s=new RuleStaging(input.getParentFile())){
            s.receive(new FileInputStream(input));RuleParser.Parsed p=s.parse();FilterIndex f=p.mergeForIndex(p,"");
            try(OutputStream out=new FileOutputStream(new File(input.getParentFile(),"published.txt"))){s.copyTo(out);}
            return f;
        }
    }
}
JAVA
javac --release 17 -encoding UTF-8 -d "$work/new" "$src/"{RuleParser,FilterIndex,RuleStaging,Net,Dns}.java "$work/LoadingPath.java" tests/LoadingMemoryBenchmark.java
wc -c "$work/list.txt"
for i in 1 2 3; do
    for variant in old new; do
        echo "run=$i variant=$variant"
        /usr/bin/time -f 'max_rss_kib=%M elapsed_s=%e' java -Xms16m -Xmx128m -XX:+UseSerialGC -cp "$work/$variant" fr.pepouz.app.LoadingMemoryBenchmark "$work/list.txt"
        cmp "$work/list.txt" "$work/published.txt"
    done
done
