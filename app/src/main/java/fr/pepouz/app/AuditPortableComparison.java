package fr.pepouz.app;

import java.util.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

/** External campaigns are declarations, not authenticated evidence. */
final class AuditPortableComparison {
    private AuditPortableComparison(){}
    static byte[] describe(InputStream source, AuditComparison.Campaign local) throws IOException {
        AuditComparison.Campaign imported=AuditCampaignFile.decode(source);
        if(!local.complete) throw new IOException("Référence importée et campagne locale complète requises");
        if(!imported.protocol.equals(local.protocol)) throw new IOException("Protocoles incompatibles");
        // Validate both sets of identifiers/values using the existing bounded codec.
        AuditCampaignFile.encode(local);
        Set<String> ids=new TreeSet<>(imported.entries.keySet());ids.addAll(local.entries.keySet());
        StringBuilder out=new StringBuilder("pepouz.comparison.declarations.v2\nreference=UNAUTHENTICATED\nprotocol=").append(local.protocol)
            .append("\nimported_version=").append(version(imported)).append("\nlocal_version=").append(version(local))
            .append("\nid\timported_scope\tlocal_scope\timported_status\tlocal_status\tunit\timported_value\tlocal_value\n");
        for(String id:ids){
            if(!id.matches("[A-Z0-9-]{1,64}"))throw new IOException("Identifiant invalide");
            SelfTest.Report.Entry a=imported.entries.get(id),b=local.entries.get(id);
            AuditMetrics.Unit unit=AuditMetrics.unit(id);
            out.append(id).append('\t').append(a==null?"-":a.scope).append('\t').append(b==null?"-":b.scope)
                .append('\t').append(a==null?"-":a.status).append('\t').append(b==null?"-":b.status)
                .append('\t').append(unit==null?"-":unit).append('\t').append(value(imported,id)).append('\t').append(value(local,id)).append('\n');
        }
        byte[] bytes=out.toString().getBytes(StandardCharsets.US_ASCII);
        if(bytes.length>AuditCampaignFile.LIMIT*2)throw new IOException("Comparaison trop volumineuse");
        return bytes;
    }
    private static String version(AuditComparison.Campaign c){return c.version.isEmpty()?"UNKNOWN":c.version+"/"+c.versionCode;}
    private static String value(AuditComparison.Campaign c,String id){Long n=c.metrics.get(id);return n==null?"-":n.toString();}
}
