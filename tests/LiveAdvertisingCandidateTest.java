package fr.pepouz.app;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.HashSet;
import java.util.List;

/** Host recipe on acquired bytes, not a population efficacy or admission test. */
public final class LiveAdvertisingCandidateTest {
    public static void main(String[] args) throws Exception {
        if(args.length!=1) throw new IllegalArgumentException("candidate path required");
        var lines=Files.readAllLines(Path.of(args[0]),java.nio.charset.StandardCharsets.US_ASCII);
        if(lines.isEmpty() || !lines.get(0).equals(ScopedAdvertisingFeed.HEADER))
            throw new AssertionError("candidate header");
        Set<String> expected=new HashSet<>();
        for(String line:lines.subList(1,lines.size())) {
            if(!line.startsWith("e:") || !expected.add(line.substring(2)))
                throw new AssertionError("non-exact or duplicate");
        }
        var parsed=ScopedAdvertisingFeed.parse(Files.newInputStream(Path.of(args[0])));
        if(expected.isEmpty() || !parsed.exact.equals(expected) || !parsed.suffix.isEmpty())
            throw new AssertionError("scope mismatch");
        var index=parsed.index(Set.of());
        int positive=0, negative=0;
        for(String name:expected) {
            if(index.decision(name)!=FilterIndex.Decision.ADVERTISING) throw new AssertionError("missed rule");
            positive++;
            String child="pepouz-recipe."+name;
            if(child.length()<=253 && !expected.contains(child)){
                if(index.decision(child)!=FilterIndex.Decision.ALLOW) throw new AssertionError("scope broadened");
                negative++;
            }
        }
        // Fixed, source-independent critical-service smoke controls. No traffic,
        // personal data or claim of representative statistical sampling.
        List<String> critical=List.of(
                "example.com","www.iana.org",
                "service-public.fr","www.service-public.fr","ameli.fr","www.ameli.fr",
                "assure.ameli.fr","franceconnect.gouv.fr","impots.gouv.fr","www.impots.gouv.fr",
                "caf.fr","www.caf.fr","francetravail.fr","www.francetravail.fr",
                "ants.gouv.fr","masecurite.interieur.gouv.fr","sante.fr","www.sante.fr",
                "monespacesante.fr","www.monespacesante.fr","laposte.fr","www.laposte.fr",
                "sncf-connect.com","www.sncf-connect.com","banque-france.fr","www.banque-france.fr",
                "cert.ssi.gouv.fr","cybermalveillance.gouv.fr","www.cybermalveillance.gouv.fr",
                "android.com","google.com","accounts.google.com","play.google.com",
                "connectivitycheck.gstatic.com","www.google.com","apple.com","www.apple.com",
                "microsoft.com","login.microsoftonline.com","github.com","api.github.com",
                "adaway.org","security.cloudflare-dns.com","protective.joindns4.eu");
        for(String name:critical) {
            if(index.decision(name)!=FilterIndex.Decision.ALLOW) throw new AssertionError("essential control blocked: "+name);
            negative++;
        }
        System.out.println("Critical-service smoke controls: "+critical.size()+"/"+critical.size()+" allowed; no representative FPR claim");
        // Independently selected from provider documentation, not the candidate.
        // One operator only; smoke coverage, not representative efficacy.
        List<String> documentedAds=List.of("googleads.g.doubleclick.net",
                "securepubads.g.doubleclick.net","pagead2.googlesyndication.com","ad.doubleclick.net");
        int hits=0;
        for(String name:documentedAds){
            boolean blocked=index.decision(name)==FilterIndex.Decision.ADVERTISING;
            if(blocked)hits++;
            System.out.println("Documented ad host "+name+" blocked="+blocked);
        }
        System.out.println("Documented ad smoke coverage: "+hits+"/"+documentedAds.size()+"; one operator; not admission evidence");
        String chosen=expected.stream().sorted().findFirst().orElseThrow();
        if(parsed.index(Set.of(chosen)).decision(chosen)!=FilterIndex.Decision.ALLOW)
            throw new AssertionError("exception ignored");
        System.out.println("Live Ads structural recipe: "+positive+" exact positives, "+negative+" negative scope/control decisions, one exception; no efficacy claim");
    }
}
