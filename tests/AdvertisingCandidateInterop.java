package fr.pepouz.app;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Random;
import java.util.Set;

/** Host-only comparison of the old source grammar with an unsigned converted fixture. */
public final class AdvertisingCandidateInterop {
    public static void main(String[] args) throws Exception {
        RuleParser.Parsed source=RuleParser.parseBoth(Files.newInputStream(Path.of(args[0])));
        RuleParser.Parsed baseline=RuleParser.parseBoth(Files.newInputStream(Path.of(args[1])));
        FilterIndex historical=source.mergeForIndex(baseline, "");
        Set<String> converted=SecurityDomainFeed.read(Files.newInputStream(Path.of(args[2])));
        FilterIndex candidate=new FilterIndex(converted, Collections.emptySet());
        String[] domains={"ads.test","other.test","safe.test","keep.test","base.test","notads.test","child.ads.test","sub.child.ads.test","exempt.test","never.test"};
        String[] prefixes={"","a.","b.","child.","x.y.","not","safe.","a.safe."};
        int checked=0;
        for(String d:domains)for(String p:prefixes){
            String q=p+d;
            if(historical.decision(q)!=candidate.decision(q))throw new AssertionError("Decision mismatch");
            checked++;
        }
        Random random=new Random(2150);
        for(int i=0;i<10000;i++){
            String q=prefixes[random.nextInt(prefixes.length)]+domains[random.nextInt(domains.length)];
            if(random.nextBoolean())q="n"+random.nextInt(1000)+"."+q;
            if(random.nextBoolean())q=q.toUpperCase(java.util.Locale.ROOT);
            if(random.nextBoolean())q+=".";
            if(historical.decision(q)!=candidate.decision(q))throw new AssertionError("Decision mismatch");
            checked++;
        }
        System.out.println("Advertising migration Java equivalence: "+checked+" synthetic decisions OK");
    }
}
