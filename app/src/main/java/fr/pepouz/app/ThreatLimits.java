package fr.pepouz.app;

import java.io.IOException;
import java.util.*;

/** What an automatic threat list may never do, checked on the phone after its signature.
 * A stolen key or a faulty factory can then neither cut an essential service nor flood the phone. */
final class ThreatLimits {
    /** The factory proposes a few hundred names for sixty days. */
    static final int MAX_NAMES=20000, NEW_PER_DAY=500, MAX_DAYS=30;
    private static final long DAY=24L*60*60*1000;
    private final Set<String> essential;
    ThreatLimits(Set<String> essential)throws IOException {
        if(essential==null||essential.isEmpty())throw new IOException("Missing essential names");
        this.essential=Collections.unmodifiableSet(new HashSet<>(essential));
    }
    /** One exact name per line, full-line comments; anything else refuses the whole asset. */
    static ThreatLimits read(byte[] text)throws IOException {
        return new ThreatLimits(SecurityDomainFeed.read(new java.io.ByteArrayInputStream(withoutAccents(text))));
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
        // A rule covers every name below it: only the essential name and its parents can cut it.
        for(String name:essential)for(int from=0;;){
            if(next.contains(name.substring(from)))throw new IOException("Threat list blocks an essential service");
            int dot=name.indexOf('.',from);if(dot<0)break;from=dot+1;
        }
        if(previous==null)return;
        long days=1+Math.min(MAX_DAYS-1,Math.max(0,sinceMs)/DAY),added=0;
        for(String name:next)if(!previous.contains(name)&&++added>days*NEW_PER_DAY)
            throw new IOException("Threat list changes too fast");
    }
}
