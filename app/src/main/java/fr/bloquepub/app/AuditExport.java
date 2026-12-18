package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.zip.*;

/** Local, bounded export encoding. No storage, network or Android dependency. */
final class AuditExport {
    static final int MAX_BYTES=2*1024*1024;
    private AuditExport(){}
    static byte[] utf8(String value) throws IOException {
        if(value==null||value.length()>MAX_BYTES)throw new IOException("Rapport absent ou trop volumineux");
        byte[] bytes=value.getBytes(StandardCharsets.UTF_8);
        if(bytes.length>MAX_BYTES)throw new IOException("Rapport trop volumineux");
        return bytes;
    }
    static final class Prepared {
        final byte[] bytes;
        final String preview,mime,extension;
        Prepared(byte[] bytes,String preview,String mime,String extension){this.bytes=bytes;this.preview=preview;this.mime=mime;this.extension=extension;}
    }
    /** Refuse huge previews instead of silently hiding data before consent. */
    static Prepared prepare(int action,String text,SelfTest.Report report)throws IOException{
        String preview=text,mime="text/plain",extension=".txt";
        if(action==3||action==4){
            if(report==null)throw new IOException("Campagne complète requise");
            preview=action==3?report.json():report.csv();mime=action==3?"application/json":"text/csv";extension=action==3?".json":".csv";
        }else if(action==5){
            preview="rapport.txt\n\n"+text+(report==null?"":"\n\nautomatique.json\n\n"+report.json()+"\n\nautomatique.csv\n\n"+report.csv())+"\n\nSHA256SUMS.txt : empreintes des fichiers ci-dessus.";
            mime="application/zip";extension=".zip";
        }else if(action<0||action>2)throw new IOException("Format inconnu");
        if(preview==null||preview.length()>128*1024)throw new IOException("Aperçu trop volumineux");
        return new Prepared(action==5?archive(text,report):utf8(preview),preview,mime,extension);
    }
    /** Portable campaign: no free text or device context; not authenticated evidence. */
    static Prepared portable(AuditComparison.Campaign campaign) throws IOException {
        if(campaign==null)throw new IOException("Campagne complète requise");
        byte[] bytes=AuditCampaignFile.encode(campaign);
        return new Prepared(bytes,new String(bytes,StandardCharsets.US_ASCII),"text/plain",".pepouz.tsv");
    }
    /** A user-selected external campaign is not authenticated evidence. */
    static Prepared portableComparison(InputStream input,AuditComparison.Campaign local)throws IOException{
        if(input==null||local==null)throw new IOException("Campagne requise");
        byte[] bytes=AuditPortableComparison.describe(input,local);
        return new Prepared(bytes,new String(bytes,StandardCharsets.US_ASCII),"text/plain",".comparison.tsv");
    }
    /** Quote every field; neutralize spreadsheet formulas, including leading whitespace. */
    static String cell(String value){
        int i=0;
        while(i<value.length()&&(Character.isWhitespace(value.charAt(i))||Character.isSpaceChar(value.charAt(i))||Character.isISOControl(value.charAt(i))||value.charAt(i)=='\ufeff'))i++;
        if((i<value.length()&&"=+-@".indexOf(value.charAt(i))>=0) || (!value.isEmpty()&&"\t\r\n".indexOf(value.charAt(0))>=0))value="'"+value;
        return "\""+value.replace("\"","\"\"")+"\"";
    }
    static byte[] archive(String text,SelfTest.Report report) throws IOException {
        byte[] txt=utf8(text);
        byte[] json=report==null?null:utf8(report.json());
        byte[] csv=report==null?null:utf8(report.csv());
        if((long)txt.length+(json==null?0:json.length+csv.length)>MAX_BYTES)throw new IOException("Archive trop volumineuse");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        StringBuilder manifest=new StringBuilder("# pepouze.audit.archive.v1\n# SHA-256; intégrité, pas authenticité\n");
        try(ZipOutputStream zip=new ZipOutputStream(bytes,StandardCharsets.UTF_8)){
            add(zip,manifest,"rapport.txt",txt);
            if(report!=null){add(zip,manifest,"automatique.json",json);add(zip,manifest,"automatique.csv",csv);}
            put(zip,"SHA256SUMS.txt",utf8(manifest.toString()));
        }
        if(bytes.size()>MAX_BYTES)throw new IOException("Archive trop volumineuse");
        return bytes.toByteArray();
    }
    private static void add(ZipOutputStream zip,StringBuilder manifest,String name,byte[] data)throws IOException{
        manifest.append(sha256(data)).append("  ").append(name).append('\n');put(zip,name,data);
    }
    private static void put(ZipOutputStream zip,String name,byte[] data)throws IOException{
        ZipEntry entry=new ZipEntry(name);entry.setTime(0);zip.putNextEntry(entry);zip.write(data);zip.closeEntry();
    }
    static String sha256(byte[] data){
        try{byte[] hash=MessageDigest.getInstance("SHA-256").digest(data);StringBuilder b=new StringBuilder(64);for(byte v:hash){b.append(Character.forDigit((v>>>4)&15,16));b.append(Character.forDigit(v&15,16));}return b.toString();}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException("SHA-256 indisponible",e);}
    }
}
