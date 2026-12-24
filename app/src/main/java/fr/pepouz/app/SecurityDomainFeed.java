package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Strict deny-only input for a future approved security feed. No I/O beyond the supplied stream. */
final class SecurityDomainFeed {
    static final int MAX_BYTES=4*1024*1024, MAX_DOMAINS=200000;
    private SecurityDomainFeed() {}

    /** ASCII domain per line, optional full-line # comments; malformed input rejects the entire feed. */
    static Set<String> read(InputStream input) throws IOException {
        Set<String> domains=new HashSet<>();
        try(InputStream in=input) {
            byte[] line=new byte[254],chunk=new byte[8192]; int used=0,total=0; boolean cr=false;
            while(true) {
                RuleParser.checkInterrupted();
                int limit=Math.min(chunk.length,MAX_BYTES-total+1);
                int count=in.read(chunk,0,limit);
                RuleParser.checkInterrupted();
                if(count==-1)break;
                if(count<=0||count>limit||count>MAX_BYTES-total)throw new IOException("Security feed too large or invalid read");
                total+=count;
                for(int i=0;i<count;i++) {
                    int b=chunk[i]&255;
                    if(b=='\n') { accept(line,used,domains);used=0;cr=false;continue; }
                    if(cr)throw new IOException("Invalid security feed newline");
                    if(b=='\r'){cr=true;continue;}
                    if(b<32||b>126||used==line.length)throw new IOException("Invalid security feed line");
                    line[used++]=(byte)b;
                }
            }
            RuleParser.checkInterrupted();
            if(cr)throw new IOException("Invalid security feed newline");
            accept(line,used,domains);
        }
        if(domains.isEmpty())throw new IOException("Empty security feed");
        return Collections.unmodifiableSet(domains);
    }
    private static void accept(byte[] bytes,int size,Set<String> domains)throws IOException {
        if(size==0||bytes[0]=='#')return;
        String s=new String(bytes,0,size,StandardCharsets.US_ASCII);
        String n=RuleParser.domain(s);
        if(n==null||s.indexOf('_')>=0||!s.equalsIgnoreCase(n)||!alphabeticFinalLabel(n))
            throw new IOException("Invalid security feed domain");
        domains.add(n);
        if(domains.size()>MAX_DOMAINS)throw new IOException("Too many security domains");
    }
    // RuleParser.domain already validates every character; underscores are rejected above.
    private static boolean alphabeticFinalLabel(String normalized) {
        char first=normalized.charAt(normalized.lastIndexOf('.')+1);
        return first>='a'&&first<='z';
    }
    /** Build against the current unpublished advertising rules and exceptions.
     * Only authenticated, parsed security domains may be supplied by production callers. */
    static FilterIndex candidate(RuleParser.Parsed current,RuleParser.Parsed builtIn,String user,Set<String> security)throws IOException {
        if(security==null||security.isEmpty())throw new IOException("Missing security domains");
        current.mergeRules(builtIn,user);
        return candidate(current.deny,current.allow,security);
    }
    /** Bound retained input entries across both indexes, including overlaps. A domain can
     * occupy one slot in each layer, so a union cardinality no longer bounds storage. */
    static void validateCapacity(Set<String> base,Set<String> advertisingExceptions,Set<String> security)throws IOException {
        validateCapacity(base,advertisingExceptions,security,Collections.emptySet());
    }
    static void validateCapacity(Set<String> base,Set<String> advertisingExceptions,Set<String> security,Set<String> securityExceptions)throws IOException {
        validateCapacity(base,advertisingExceptions,security,securityExceptions,0);
    }
    static void validateCapacity(Set<String> base,Set<String> advertisingExceptions,Set<String> security,Set<String> securityExceptions,int exactCount)throws IOException {
        RuleParser.checkInterrupted();
        if(exactCount<0||(long)base.size()+exactCount+security.size()>RuleParser.MAX_RULES||security.size()>MAX_DOMAINS||
                (long)advertisingExceptions.size()+securityExceptions.size()>RuleParser.MAX_RULES)
            throw new IOException("Security candidate too large");
        RuleParser.checkInterrupted();
    }
    /** Historical advertising exceptions apply only to the advertising layer. */
    static FilterIndex candidate(Set<String> base,Set<String> advertisingExceptions,Set<String> security)throws IOException {
        return candidate(base,advertisingExceptions,security,Collections.emptySet());
    }
    static FilterIndex candidate(Set<String> base,Set<String> advertisingExceptions,Set<String> security,Set<String> securityExceptions)throws IOException {
        validateCapacity(base,advertisingExceptions,security,securityExceptions);
        FilterIndex advertising=FilterIndex.interruptible(base,advertisingExceptions);
        if(security.isEmpty())return advertising;
        return FilterIndex.withSecurity(advertising,security,securityExceptions);
    }
}
