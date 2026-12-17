package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Candidate wire grammar, not yet admitted by the signed production pipeline.
 * Every rule has an explicit scope; the legacy strict domain reader rejects this format. */
final class ScopedAdvertisingFeed {
    static final int MAX_RULES=100000;
    static final String HEADER="pepouz:ads:scope:v1";
    private static final byte[] HEADER_BYTES=HEADER.getBytes(StandardCharsets.US_ASCII);
    private ScopedAdvertisingFeed() {}
    /** Immutable scoped rules, suitable for carrying verified data without losing scope. */
    static final class Parsed {
        final Set<String> exact,suffix;
        private Parsed(Set<String> exact,Set<String> suffix){
            this.exact=Collections.unmodifiableSet(exact);
            this.suffix=Collections.unmodifiableSet(suffix);
        }
        FilterIndex index(Set<String> exceptions)throws IOException {
            if(exceptions.size()>RuleParser.MAX_RULES)throw new IOException("Too many exceptions");
            return FilterIndex.withExactAdvertising(suffix,exceptions,exact);
        }
    }
    /** Decode only the authenticated advertising family. Legacy suffix bodies remain compatible. */
    static Parsed signed(byte[] body)throws IOException {
        boolean scoped=body.length>HEADER_BYTES.length&&body[HEADER_BYTES.length]=='\n';
        for(int i=0;scoped&&i<HEADER_BYTES.length;i++)scoped=body[i]==HEADER_BYTES[i];
        if(scoped)return parse(new ByteArrayInputStream(body));
        return new Parsed(Collections.emptySet(),SecurityDomainFeed.read(new ByteArrayInputStream(body)));
    }
    static FilterIndex read(InputStream input,Set<String> exceptions)throws IOException {
        return parse(input).index(exceptions);
    }
    static Parsed parse(InputStream input)throws IOException {
        Set<String> exact=new HashSet<>(),suffix=new HashSet<>();
        try(InputStream in=input) {
            byte[] line=new byte[255],chunk=new byte[8192]; int used=0,total=0; boolean header=false;
            while(true){
                RuleParser.checkInterrupted();
                int limit=Math.min(chunk.length,SecurityDomainFeed.MAX_BYTES-total+1);
                int count=in.read(chunk,0,limit);
                RuleParser.checkInterrupted();
                if(count==-1)break;
                if(count<=0||count>limit||count>SecurityDomainFeed.MAX_BYTES-total)
                    throw new IOException("Advertising feed too large or invalid read");
                total+=count;
                for(int pos=0;pos<count;pos++){
                    int b=chunk[pos]&255;
                    if(b=='\n'){
                        if(!header){
                            if(used!=HEADER_BYTES.length)throw new IOException("Wrong scoped format");
                            for(int i=0;i<used;i++)if(line[i]!=HEADER_BYTES[i])throw new IOException("Wrong scoped format");
                            header=true;used=0;continue;
                        }
                        if(used<3||line[1]!=':')throw new IOException("Missing rule scope");
                        Set<String> target;
                        if(line[0]=='e')target=exact;else if(line[0]=='s')target=suffix;else throw new IOException("Unknown scope");
                        // Decode only the domain, not a second prefixed String per rule.
                        String name=new String(line,2,used-2,StandardCharsets.US_ASCII),canonical=RuleParser.domain(name);used=0;
                        if(canonical==null||!name.equals(canonical)||name.indexOf('_')>=0||name.charAt(name.lastIndexOf('.')+1)<'a'||name.charAt(name.lastIndexOf('.')+1)>'z')throw new IOException("Invalid domain");
                        if(!target.add(name)||(long)exact.size()+suffix.size()>MAX_RULES)throw new IOException("Duplicate or excessive rules");
                    }else{if(b<32||b>126||used==line.length)throw new IOException("Invalid scoped line");line[used++]=(byte)b;}
                }
            }
            RuleParser.checkInterrupted();
            if(used!=0)throw new IOException("Missing final newline");
        }
        if(exact.isEmpty()&&suffix.isEmpty())throw new IOException("Empty scoped feed");
        return new Parsed(exact,suffix);
    }
}
