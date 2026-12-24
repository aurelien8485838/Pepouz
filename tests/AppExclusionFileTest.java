package fr.pepouz.app;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public final class AppExclusionFileTest {
    static int n;
    static void ok(boolean b){n++;if(!b)throw new AssertionError("case "+n);}
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("exclusions-test"), path=dir.resolve("state");
        Set<String> a=Set.of("app.a"), b=Set.of("app.b");
        try{
            AppExclusionFile f=new AppExclusionFile(path);
            ok(f.read(a).equals(a));ok(f.write(a));ok(f.read(b).equals(a));
            AppExclusionFile broken=new AppExclusionFile(path,(x,y)->{throw new IOException("injected");});
            ok(!broken.write(b));ok(new AppExclusionFile(path).read(b).equals(a));
            AppExclusionStore store=new AppExclusionStore(a);
            ok(!store.save(a,b,broken::write));ok(store.current().equals(a));ok(f.read(b).equals(a));
            ok(!f.write(Set.of("")));ok(f.read(b).equals(a));
            ok(f.write(Collections.emptySet()));ok(new AppExclusionFile(path).read(a).isEmpty());
            Files.write(path,new byte[]{1,2,3});ok(f.read(a).isEmpty());
            ok(f.write(b));Files.write(path,new byte[]{0},StandardOpenOption.APPEND);ok(f.read(a).isEmpty());
            ok(f.write(b));ok(f.read(a).equals(b));
            byte[] valid=Files.readAllBytes(path);
            valid[15]^=1;Files.write(path,valid);ok(f.read(a).isEmpty());
            try(DataOutputStream old=new DataOutputStream(Files.newOutputStream(path))){old.writeInt(0x50455831);old.writeInt(1);old.writeUTF("app.legacy");}
            ok(f.read(a).equals(Set.of("app.legacy")));ok(f.write(b));ok(f.read(a).equals(b));
            Files.write(path,new byte[]{0x50,0x45,0x58,0x32,0x7f,-1,-1,-1});ok(f.read(a).isEmpty());
            Path abandoned=Files.createTempFile(dir,"pepouz-state-",".tmp");
            Path other=Files.createTempFile(dir,"pepouz-other-",".tmp");f.cleanTemps();ok(!Files.exists(abandoned));ok(Files.exists(other));Files.delete(other);
            ok(Files.exists(path));ok(f.write(b));
            try(var paths=Files.list(dir)){ok(paths.count()==1);}
        }finally{try(var paths=Files.list(dir)){for(Path p:paths.toList())Files.delete(p);}Files.delete(dir);}
        System.out.println("App exclusion file: "+n+" assertions OK");
    }
}
