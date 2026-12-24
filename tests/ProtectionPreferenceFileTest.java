package fr.pepouz.app;
import java.nio.file.*;
import java.io.IOException;
final class ProtectionPreferenceFileTest {
    static int checks;
    static void check(boolean ok){checks++;if(!ok)throw new AssertionError("check "+checks);}
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("protection-test");
        try{
            Path p=dir.resolve("security"), a=dir.resolve("advertising"), e=dir.resolve("exceptions");
            ProtectionPreferenceFile sec=new ProtectionPreferenceFile(p), ads=new ProtectionPreferenceFile(a), exc=new ProtectionPreferenceFile(e);
            check(sec.read("false","true").equals("false"));
            check(sec.writeMigrating("false","true",()->true));
            check(new ProtectionPreferenceFile(p).read("false","true").equals("true"));
            check(ads.write("false"));check(sec.read("false","true").equals("true"));
            check(exc.write(""));check(exc.read("example.org","!").isEmpty());
            check(exc.write("example.org\nexample.net"));check(exc.read("","!").equals("example.org\nexample.net"));
            check(!sec.writeMigrating("true","false",()->false));check(sec.read("false","true").equals("true"));
            ProtectionPreferenceFile failing=new ProtectionPreferenceFile(new AppExclusionFile(p,(from,to)->{throw new IOException("injected");}));
            check(!failing.write("false"));check(sec.read("false","true").equals("true"));
            int[] n={0};ProtectionPreferenceFile secondFail=new ProtectionPreferenceFile(new AppExclusionFile(p,(from,to)->{if(++n[0]==2)throw new IOException("injected");Files.move(from,to,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}));
            check(!secondFail.writeMigrating("true","false",()->true));check(n[0]==2);check(sec.read("false","true").equals("true"));
            byte[] b=Files.readAllBytes(a);b[b.length-1]^=1;Files.write(a,b);check(ads.read("false","true").equals("true"));
            Files.write(e,new byte[]{1,2,3});check(exc.read("example.org","!").equals("!"));
            String unicode="例".repeat(32768);check(exc.write(unicode));check(exc.read("","!").equals(unicode));
            Files.write(e,new byte[]{1,2,3});check(!exc.write("x".repeat(70000)));check(exc.read("","!").equals("!"));
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(dir)){for(Path p:paths.sorted(java.util.Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("ProtectionPreferenceFile: "+checks+" assertions OK");
    }
}
