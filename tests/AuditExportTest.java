package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;
public final class AuditExportTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("Audit export "+(checks+1));checks++;}
    static Map<String,byte[]> unzip(byte[] data)throws IOException{
        Map<String,byte[]> files=new LinkedHashMap<>();
        try(ZipInputStream zip=new ZipInputStream(new ByteArrayInputStream(data),StandardCharsets.UTF_8)){
            ZipEntry e;while((e=zip.getNextEntry())!=null){ok(files.put(e.getName(),zip.readAllBytes())==null);zip.closeEntry();}
        }return files;
    }
    static void oversized(String text,SelfTest.Report r)throws Exception{try{AuditExport.archive(text,r);throw new AssertionError("Oversize accepted");}catch(IOException expected){ok(true);}}
    public static void main(String[] args)throws Exception{
        for(String s:new String[]{"=1+1"," +1","-1","@x","\ttext","\rtext","\ntext","\ufeff=1","\u00a0=1"})ok(AuditExport.cell(s).startsWith("\"'"));
        ok(AuditExport.cell("a,\"b\"\nç").equals("\"a,\"\"b\"\"\nç\""));
        SelfTest.Report r=new SelfTest.Report();r.add("ID",SelfTest.Scope.LIVE_SNAPSHOT,SelfTest.Status.INFO,"=1,é\n\"test\"");
        ok(r.csv().contains("\"LIVE_SNAPSHOT\",\"INFO\",\"\",\"'=1,é\n\"\"test\"\"\""));
        byte[] archive=AuditExport.archive("Pépouz’\n",r);Map<String,byte[]> files=unzip(archive);
        ok(files.keySet().equals(new LinkedHashSet<>(Arrays.asList("rapport.txt","automatique.json","automatique.csv","SHA256SUMS.txt"))));
        ok(Arrays.equals(files.get("rapport.txt"),AuditExport.utf8("Pépouz’\n")));
        ok(Arrays.equals(files.get("automatique.json"),AuditExport.utf8(r.json())));
        ok(Arrays.equals(files.get("automatique.csv"),AuditExport.utf8(r.csv())));
        String manifest=new String(files.remove("SHA256SUMS.txt"),StandardCharsets.UTF_8);
        for(Map.Entry<String,byte[]> e:files.entrySet())ok(manifest.contains(AuditExport.sha256(e.getValue())+"  "+e.getKey()+"\n"));
        ok(AuditExport.sha256(new byte[0]).equals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        ok(unzip(AuditExport.archive("aucune campagne",null)).size()==2);
        oversized("x".repeat(AuditExport.MAX_BYTES+1),null);oversized("é".repeat(AuditExport.MAX_BYTES/2+1),null);oversized("x".repeat(AuditExport.MAX_BYTES),r);
        for(int action=0;action<6;action++){
            AuditExport.Prepared prepared=AuditExport.prepare(action,"Pépouz’",r);
            ok(prepared.extension.equals(new String[]{".txt",".txt",".txt",".json",".csv",".zip"}[action]));
            if(action<5)ok(Arrays.equals(prepared.bytes,AuditExport.utf8(prepared.preview)));
            else {ok(unzip(prepared.bytes).size()==4);ok(prepared.preview.contains(r.json()));ok(prepared.preview.contains(r.csv()));}
        }
        for(int action:new int[]{3,4,6}){try{AuditExport.prepare(action,"x",null);throw new AssertionError();}catch(IOException expected){ok(true);}}
        try{AuditExport.prepare(2,"x".repeat(128*1024+1),null);throw new AssertionError();}catch(IOException expected){ok(true);}
        System.out.println("Audit export: "+checks+" assertions OK");
    }
}
