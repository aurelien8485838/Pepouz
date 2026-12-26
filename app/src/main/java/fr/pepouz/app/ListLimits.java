package fr.pepouz.app;

import java.io.IOException;
import java.util.*;

/** What an automatic list may never do, checked on the phone after its signature.
 * A stolen key or a faulty factory can then neither cut an essential service nor flood the phone. */
final class ListLimits {
    /** The factory proposes a few hundred names for sixty days. */
    static final int MAX_NAMES=20000, NEW_PER_DAY=500, MAX_DAYS=30;
    /** Advertising: five thousand rules today. A step may add 300 rules and drop a third of them for each day elapsed. */
    static final int MAX_ADS=30000, NEW_ADS_PER_DAY=300;
    private static final long DAY=24L*60*60*1000;
    private final Set<String> essential;
    ListLimits(Set<String> essential)throws IOException {
        if(essential==null||essential.isEmpty())throw new IOException("Missing essential names");
        this.essential=Collections.unmodifiableSet(new HashSet<>(essential));
    }
    /** One exact name per line, full-line comments; anything else refuses the whole asset. */
    static ListLimits read(byte[] text)throws IOException {
        return new ListLimits(SecurityDomainFeed.read(new java.io.ByteArrayInputStream(withoutAccents(text))));
    }
    // Comments are written in French; the strict reader accepts plain characters only.
    private static byte[] withoutAccents(byte[] text)throws IOException {
        java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream(text.length);
        boolean comment=false,start=true;
        for(byte b:text){
            if(start)comment=b=='#';
            start=b=='\n';
            if(!comment||start)out.write(b);
        }
        return out.toByteArray();
    }
    /** previous is null when the phone holds no list yet. The allowance grows with the days spent without an update,
     * so a phone left in a drawer catches up by itself and a refused jump is never refused for ever. */
    void check(Set<String> previous,Set<String> next,long sinceMs)throws IOException {
        if(next.size()>MAX_NAMES)throw new IOException("Threat list too long");
        keepEssential(next);
        if(previous!=null&&missing(next,previous)>days(sinceMs)*NEW_PER_DAY)throw new IOException("Threat list changes too fast");
    }
    /** Same promises for an advertising list that the root did not sign word for word. */
    void checkAds(Set<String> previousExact,Set<String> previousSuffix,Set<String> exact,Set<String> suffix,long sinceMs)throws IOException {
        if((long)exact.size()+suffix.size()>MAX_ADS)throw new IOException("Advertising list too long");
        keepEssential(suffix);
        for(String name:essential)if(exact.contains(name))throw new IOException("Advertising list blocks an essential service");
        if(previousExact==null)return;
        long days=days(sinceMs),before=(long)previousExact.size()+previousSuffix.size();
        if(missing(exact,previousExact)+missing(suffix,previousSuffix)>days*NEW_ADS_PER_DAY||
                (missing(previousExact,exact)+missing(previousSuffix,suffix))*3>days*before)
            throw new IOException("Advertising list changes too fast");
    }
    // A rule covers every name below it: only the essential name and its parents can cut it.
    private void keepEssential(Set<String> rules)throws IOException {
        for(String name:essential)for(int from=0;;){
            if(rules.contains(name.substring(from)))throw new IOException("List blocks an essential service");
            int dot=name.indexOf('.',from);if(dot<0)break;from=dot+1;
        }
    }
    private static long days(long sinceMs){return 1+Math.min(MAX_DAYS-1,Math.max(0,sinceMs)/DAY);}
    private static long missing(Set<String> from,Set<String> in){long n=0;for(String name:from)if(!in.contains(name))n++;return n;}
}
