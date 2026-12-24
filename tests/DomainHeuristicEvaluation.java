package fr.pepouz.app;

import java.io.IOException;
import java.io.Reader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Host-only evaluation of explicitly labelled, independent research corpora.
 * Never run on private navigation data. No domain is included in the output. */
public final class DomainHeuristicEvaluation {
    private static final int MAX_ROWS = 200_000;
    private static final int MAX_LINE = 265; // 9-char label + tab + 254-char name + CR
    private static final long MAX_BYTES = 32L * 1024 * 1024;
    private DomainHeuristicEvaluation() {}

    static final class Summary {
        private final int[][] counts = new int[2][DomainHeuristics.ALL_SIGNALS+1];
        private final int[] totals = new int[2];
        int count(int category, int mask) { return counts[category][mask]; }
        int total(int category) { return totals[category]; }
        void print(PrintWriter out) {
            out.println("mask\tbenign\tmalicious");
            for(int mask=0;mask<=DomainHeuristics.ALL_SIGNALS;mask++)
                out.println(mask+"\t"+count(0,mask)+"\t"+count(1,mask));
            out.println("total\t"+total(0)+"\t"+total(1));
            out.flush();
        }
    }

    static Summary evaluate(Reader reader) throws IOException {
        return evaluate(reader, new HashSet<>());
    }

    private static Summary evaluate(Reader reader, Set<String> seen) throws IOException {
        Summary summary = new Summary();
        String line;
        int rows=0;
        while((line=boundedLine(reader))!=null) {
            if(++rows>MAX_ROWS) throw new IOException("Corpus row limit");
            int tab=line.indexOf('\t');
            if(tab<0) throw new IOException("Invalid corpus row");
            String label=line.substring(0,tab);
            int category;
            if("benign".equals(label)) category=0;
            else if("malicious".equals(label)) category=1;
            else throw new IOException("Invalid corpus label");
            String name=line.substring(tab+1);
            int mask=DomainHeuristics.signals(name);
            if(mask==DomainHeuristics.INVALID) throw new IOException("Invalid corpus domain");
            String canonical=name.toLowerCase(Locale.ROOT);
            if(canonical.endsWith(".")) canonical=canonical.substring(0,canonical.length()-1);
            if(!seen.add(canonical)) throw new IOException("Duplicate corpus domain");
            summary.counts[category][mask]++;
            summary.totals[category]++;
        }
        if(summary.total(0)==0 || summary.total(1)==0) throw new IOException("Both classes required");
        return summary;
    }

    /** Reject exact or ancestor/descendant leakage between development and holdout.
     * Sibling domains and shared operators still require independent provenance review. */
    static Summary holdout(Reader development, Reader evaluation) throws IOException {
        Set<String> train = new HashSet<>(), test = new HashSet<>();
        evaluate(development, train);
        Summary result = evaluate(evaluation, test);
        for (String domain : test) if (covered(train, domain)) throw new IOException("Corpus overlap");
        for (String domain : train) if (covered(test, domain)) throw new IOException("Corpus overlap");
        return result;
    }

    /** Group-labelled holdout: label, opaque provenance group, DNS name.
     * Each group contributes at most one observation to this conservative mode.
     * Group identities are supplied by the curator, not inferred from DNS names. */
    static Summary groupedHoldout(Reader development, Reader evaluation) throws IOException {
        Set<String> groups = new HashSet<>(), train = new HashSet<>(), test = new HashSet<>();
        grouped(development, groups, train);
        Summary result = grouped(evaluation, groups, test);
        for (String domain : test) if (covered(train, domain)) throw new IOException("Corpus overlap");
        for (String domain : train) if (covered(test, domain)) throw new IOException("Corpus overlap");
        return result;
    }

    private static Summary grouped(Reader reader, Set<String> groups, Set<String> domains) throws IOException {
        Summary result = new Summary();
        String line;
        int rows = 0;
        while ((line = boundedLine(reader, MAX_LINE + 65)) != null) {
            if (++rows > MAX_ROWS) throw new IOException("Corpus row limit");
            String[] fields = line.split("\\t", -1);
            if (fields.length != 3 || !fields[1].matches("[a-z0-9][a-z0-9_-]{0,63}")) throw new IOException("Invalid group row");
            int category = "benign".equals(fields[0]) ? 0 : "malicious".equals(fields[0]) ? 1 : -1;
            int mask = DomainHeuristics.signals(fields[2]);
            if (category < 0 || mask == DomainHeuristics.INVALID) throw new IOException("Invalid group row");
            String canonical = fields[2].toLowerCase(Locale.ROOT);
            if (canonical.endsWith(".")) canonical = canonical.substring(0, canonical.length()-1);
            if (!groups.add(fields[1]) || !domains.add(canonical)) throw new IOException("Repeated group or domain");
            result.counts[category][mask]++;
            result.totals[category]++;
        }
        // Reject ancestor/descendant pairs within a split as well as across splits.
        // Start at the parent, not the domain itself (which is in the set).
        for (String domain : domains) {
            int dot = domain.indexOf('.');
            if (dot >= 0 && covered(domains, domain.substring(dot + 1)))
                throw new IOException("Related domains within corpus");
        }
        if (result.total(0)==0 || result.total(1)==0) throw new IOException("Both classes required");
        return result;
    }

    private static boolean covered(Set<String> names, String domain) {
        for (;;) {
            if (names.contains(domain)) return true;
            int dot = domain.indexOf('.');
            if (dot < 0) return false;
            domain = domain.substring(dot + 1);
        }
    }

    /** Descriptive inventory of a single, already available source. No class or
     * performance inference: in particular, a source listing is not ground truth. */
    static final class Inventory {
        final int[] counts = new int[DomainHeuristics.ALL_SIGNALS+1];
        int total;
        void print(PrintWriter out) {
            out.println("mask\tlisted");
            for(int mask=0;mask<counts.length;mask++) out.println(mask+"\t"+counts[mask]);
            out.println("total\t"+total);
            out.flush();
        }
    }
    static Inventory inventory(Reader reader)throws IOException {
        Inventory result=new Inventory();
        Set<String> seen=new HashSet<>();
        String name;
        while((name=boundedLine(reader))!=null){
            if(result.total>=MAX_ROWS)throw new IOException("Corpus row limit");
            int mask=DomainHeuristics.signals(name);
            if(mask==DomainHeuristics.INVALID)throw new IOException("Invalid corpus domain");
            String canonical=name.toLowerCase(Locale.ROOT);
            if(canonical.endsWith("."))canonical=canonical.substring(0,canonical.length()-1);
            if(!seen.add(canonical))throw new IOException("Duplicate corpus domain");
            result.counts[mask]++;result.total++;
        }
        if(result.total==0)throw new IOException("Empty corpus");
        return result;
    }

    private static String boundedLine(Reader reader) throws IOException {
        return boundedLine(reader, MAX_LINE);
    }

    private static String boundedLine(Reader reader, int limit) throws IOException {
        StringBuilder line=new StringBuilder();
        int c;
        while((c=reader.read())!=-1 && c!='\n') {
            if(line.length()>=limit) throw new IOException("Corpus line limit");
            line.append((char)c);
        }
        if(c==-1 && line.length()==0) return null;
        if(line.length()>0 && line.charAt(line.length()-1)=='\r') line.setLength(line.length()-1);
        return line.toString();
    }

    public static void main(String[] args) {
        boolean inventory=args.length==2&&"--inventory".equals(args[0]);
        boolean grouped=args.length==3&&"--grouped-holdout".equals(args[0]);
        boolean holdout=args.length==3&&"--holdout".equals(args[0]);
        if(args.length!=1&&!inventory&&!holdout&&!grouped) { System.err.println("Usage: DomainHeuristicEvaluation [--inventory] CORPUS | --holdout DEVELOPMENT EVALUATION | --grouped-holdout DEVELOPMENT EVALUATION"); System.exit(2); }
        try {
            if(holdout || grouped) {
                Path training=Path.of(args[1]), testing=Path.of(args[2]);
                if(!Files.isRegularFile(training)||!Files.isRegularFile(testing)||Files.size(training)>MAX_BYTES||Files.size(testing)>MAX_BYTES) throw new IOException("Corpus size limit");
                try(Reader a=Files.newBufferedReader(training,StandardCharsets.US_ASCII); Reader b=Files.newBufferedReader(testing,StandardCharsets.US_ASCII)) {
                    (grouped ? groupedHoldout(a,b) : holdout(a,b)).print(new PrintWriter(System.out));
                }
                return;
            }
            Path path=Path.of(args[inventory?1:0]);
            if(!Files.isRegularFile(path) || Files.size(path)>MAX_BYTES) throw new IOException("Corpus size limit");
            try(Reader reader=Files.newBufferedReader(path,StandardCharsets.US_ASCII)) {
                if(inventory)inventory(reader).print(new PrintWriter(System.out));
                else evaluate(reader).print(new PrintWriter(System.out));
            }
        } catch(IOException | RuntimeException rejected) {
            // Deliberately omit the path, the input row, and exception detail.
            System.err.println("Corpus rejected: check format, limits, labels and uniqueness.");
            System.exit(1);
        }
    }
}
