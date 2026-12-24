package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Bounded portable interchange, without free text, identifiers of devices or network addresses.
 * Imported declarations are not authenticated evidence. */
final class AuditCampaignFile {
    static final int LIMIT=65536, MAX_ROWS=256;
    private static final String MAGIC="pepouz.campaign.v1", MAGIC_V2="pepouz.campaign.v2";
    private AuditCampaignFile(){}
    static byte[] encode(AuditComparison.Campaign campaign) throws IOException {
        if(!campaign.complete || !campaign.protocol.matches("[a-zA-Z0-9-]{1,64}") || campaign.entries.isEmpty() || campaign.entries.size()>MAX_ROWS)throw invalid();
        // Deliberately omit the historical free-form context. Import cannot assert comparability.
        StringBuilder b=new StringBuilder(campaign.version.isEmpty()?MAGIC:MAGIC_V2).append('\n').append(campaign.protocol).append('\n');
        if(!campaign.version.isEmpty())b.append(campaign.version).append('\t').append(campaign.versionCode).append('\n');
        for(SelfTest.Report.Entry e:campaign.entries.values()){
            Long metric=campaign.metrics.get(e.id);
            b.append(e.id).append('\t').append(e.scope).append('\t').append(e.status).append('\t').append(metric==null?"-":metric).append('\n');
        }
        byte[] bytes=b.toString().getBytes(StandardCharsets.UTF_8);
        decode(new ByteArrayInputStream(bytes)); // enforce identical writer/reader constraints
        return bytes;
    }
    static AuditComparison.Campaign decode(InputStream in) throws IOException {
        ByteArrayOutputStream data=new ByteArrayOutputStream();
        byte[] buffer=new byte[4096];
        for(;;){if(Thread.currentThread().isInterrupted())throw new InterruptedIOException("Import annulé");int n=in.read(buffer);if(n<0)break;if(n==0||n>LIMIT-data.size())throw invalid();data.write(buffer,0,n);}
        if(Thread.currentThread().isInterrupted())throw new InterruptedIOException("Import annulé");
        byte[] raw=data.toByteArray();
        for(byte v:raw)if(v!='\n'&&v!='\t'&&(v<32||v>126))throw invalid();
        String[] lines=new String(raw,StandardCharsets.US_ASCII).split("\n",-1);
        boolean v2=MAGIC_V2.equals(lines[0]);int first=v2?3:2;
        if(lines.length<first+2||lines.length>MAX_ROWS+first+1||(!v2&&!MAGIC.equals(lines[0]))||!lines[1].matches("[a-zA-Z0-9-]{1,64}")||!lines[lines.length-1].isEmpty())throw invalid();
        String version="";int code=0;
        if(v2){String[] metadata=lines[2].split("\t",-1);
            if(metadata.length!=2||metadata[0].isEmpty()||!metadata[1].matches("[1-9][0-9]{0,9}"))throw invalid();
            try{code=Integer.parseInt(metadata[1]);}catch(NumberFormatException ex){throw invalid();}
            version=metadata[0];if(!AuditComparison.validVersion(version,code))throw invalid();
        }
        SelfTest.Report report=new SelfTest.Report();Set<String> seen=new HashSet<>();
        for(int i=first;i<lines.length-1;i++){
            String[] f=lines[i].split("\t",-1);
            if(f.length!=4||!f[0].matches("[A-Z0-9-]{1,64}")||!seen.add(f[0]))throw invalid();
            try {
                SelfTest.Scope scope=SelfTest.Scope.valueOf(f[1]);SelfTest.Status status=SelfTest.Status.valueOf(f[2]);
                report.add(f[0],scope,status,"Import non authentifié");
                if(!f[3].equals("-")){
                    AuditMetrics.Unit unit=AuditMetrics.unit(f[0]);
                    if(unit==null||status!=SelfTest.Status.INFO||scope!=(unit==AuditMetrics.Unit.KIB?SelfTest.Scope.LIVE_SNAPSHOT:SelfTest.Scope.SYNTHETIC)||!f[3].matches("0|[1-9][0-9]{0,18}"))throw invalid();
                    report.metric(f[0],Long.parseLong(f[3]));
                }
            }catch(IllegalArgumentException ex){throw invalid();}
        }
        // No trusted completion or context claim can be recovered from an external file.
        return new AuditComparison.Campaign(lines[1],"",false,report,version,code);
    }
    private static IOException invalid(){return new IOException("Format de campagne invalide ou non pris en charge");}
}
