package fr.bloquepub.app;

import android.content.Context;
import android.content.pm.*;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Exercises actual Updates and ApkProvider on isolated, deliberately limited host doubles. */
public final class UpdateHandoffTest {
    private static int checks;
    private static final String PKG=UpdatePolicy.OFFICIAL_PACKAGE;
    interface Checked { void run() throws Exception; }
    private static void ok(boolean b){if(!b)throw new AssertionError("Update handoff #"+(checks+1));checks++;}
    private static void denied(Checked action)throws Exception{
        try{action.run();throw new AssertionError("unexpected descriptor #"+(checks+1));}catch(FileNotFoundException expected){checks++;}
    }
    private static PackageInfo info(String pkg,String version,int code,String cert){
        PackageInfo p=new PackageInfo();p.packageName=pkg;p.versionName=version;p.versionCode=code;
        p.signatures=new Signature[]{new Signature(cert)};p.signingInfo=new SigningInfo(p.signatures);return p;
    }
    private static UpdatePolicy.Release stage(Context c,String version,int code,byte[] content)throws Exception{
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        String tag="v"+version;
        UpdatePolicy.Release r=UpdatePolicy.release(tag,false,false,UpdatePolicy.NAME,"uploaded",UpdatePolicy.BASE+tag+"/"+UpdatePolicy.NAME,"sha256:"+digest,content.length);
        Path tmp=new File(c.files,"synthetic.part").toPath();Files.write(tmp,content);
        Files.move(tmp,Updates.apk(c).toPath(),StandardCopyOption.REPLACE_EXISTING);
        Files.writeString(new File(c.files,"update.receipt").toPath(),r.receipt(),StandardCharsets.US_ASCII);
        c.pm.archive=info(PKG,version,code,"cert-A");return r;
    }
    public static void main(String[] args)throws Exception{
        Path dir=Files.createTempDirectory("update-handoff-");
        try{
            PackageManager pm=new PackageManager();pm.current=info(PKG,"1.7.0",27,"cert-A");
            Context c=new Context(dir.toFile(),PKG,pm);ApkProvider provider=new ApkProvider();provider.attachForTest(c);
            ok(provider.onCreate());ok(Updates.verifiedUri(c)==null);ok(Updates.verifiedUri(null)==null);
            byte[] a={11,12,13}, b={21,22,23};
            UpdatePolicy.Release first=stage(c,"1.7.1",28,a);
            Uri old=Updates.verifiedUri(c);ok(old!=null&&old.equals(ApkProvider.uri(first)));
            ok(Updates.ready(c));ok("application/vnd.android.package-archive".equals(provider.getType(old)));
            ok(((MatrixCursor)provider.query(old,null,null,null,null)).row[1].equals(first.size));
            denied(()->provider.openFile(old,"rw"));denied(()->provider.openFile(ApkProvider.LEGACY_URI,"r"));
            for(String forged:new String[]{old+"?a=1",old+"#f",old.toString().replace(".apk/",".apk.bad/"),old.toString().replace("/v1","/%761"),old+"/"}){
                Uri u=Uri.parse(forged);ok(provider.getType(u)==null);ok(provider.query(u,null,null,null,null)==null);denied(()->provider.openFile(u,"r"));
            }
            // Replacing the private file after an earlier offer must not change its URI's meaning.
            try(ParcelFileDescriptor original=provider.openFile(old,"r")){
                UpdatePolicy.Release second=stage(c,"1.7.2",29,b);
                Uri now=Updates.verifiedUri(c);ok(now!=null&&now.equals(ApkProvider.uri(second))&&!old.equals(now));
                ok(provider.getType(old)==null);ok(provider.query(old,null,null,null,null)==null);denied(()->provider.openFile(old,"r"));
                try(ParcelFileDescriptor next=provider.openFile(now,"r")){ok(Arrays.equals(next.readAllForTest(),b));}
                ok(Arrays.equals(original.readAllForTest(),a)); // OS file descriptor, not a future path lookup.
                Build.VERSION.SDK_INT=26;
                try(ParcelFileDescriptor fd=provider.openFile(now,"r")){ok(Arrays.equals(fd.readAllForTest(),b));}
                ok(pm.lastFlags==PackageManager.GET_SIGNATURES);Build.VERSION.SDK_INT=28;
                try(ParcelFileDescriptor fd=provider.openFile(now,"r")){ok(Arrays.equals(fd.readAllForTest(),b));}
                // Android 9 returns no certificate for an archive unless the older flag is present too.
                ok(pm.lastFlags==(PackageManager.GET_SIGNING_CERTIFICATES|PackageManager.GET_SIGNATURES));
                pm.archive=info(PKG,"1.7.2",29,"cert-B");ok(Updates.verifiedUri(c)==null);denied(()->provider.openFile(now,"r"));
                pm.archive=info(PKG,"1.7.2",29,"cert-A");
                int parsed=pm.archiveReads;Files.write(Updates.apk(c).toPath(),new byte[]{21,22,99});
                denied(()->provider.openFile(now,"r"));ok(pm.archiveReads==parsed);ok(Updates.verifiedUri(c)==null);
                c.failRevoke=true;int cleared=Notifications.cleared;Updates.cleanup(c);
                ok(!Updates.apk(c).exists());ok(!new File(c.files,"update.receipt").exists());ok(c.revocations==2);ok(Notifications.cleared==cleared+1);
                denied(()->provider.openFile(now,"r"));ok(provider.query(now,null,null,null,null)==null);
            }
            // Both the public package identity and plain stable version are required before networking.
            c.pkg=PKG+".experimental";pm.current=info(c.pkg,"1.7.0",27,"cert-A");
            ok(Updates.check(c,()->true).contains("indisponible"));ok(Net.requests==0);
            UpdatePolicy.Release injected=stage(c,"1.7.2",29,b);
            ok(Updates.verifiedUri(c)==null);denied(()->provider.openFile(ApkProvider.uri(injected),"r"));
            c.pkg=PKG;pm.current=info(PKG,"1.7.0-experimental",27,"cert-A");
            ok(Updates.check(c,()->true).contains("indisponible"));ok(Net.requests==0);
            // Hold the cleanup monitor so simultaneous requests must coalesce.
            Thread worker;
            int requests=c.applicationContextRequests;
            synchronized(Updates.class){
                Files.writeString(new File(c.files,"update.part.apk").toPath(),"partial");
                Updates.cleanupAsync(c);
                Updates.cleanupAsync(c);
                ok(c.applicationContextRequests==requests+1);
                worker=Thread.getAllStackTraces().keySet().stream()
                        .filter(t->t.getName().equals("bp-update-cleanup")).findFirst().orElseThrow();
                ok(worker.isAlive());
            }
            worker.join(5000);
            ok(!worker.isAlive());ok(!new File(c.files,"update.part.apk").exists());
            synchronized(Updates.class){
                Updates.cleanupAsync(c);
                ok(c.applicationContextRequests==requests+2);
                worker=Thread.getAllStackTraces().keySet().stream()
                        .filter(t->t.getName().equals("bp-update-cleanup")).findFirst().orElseThrow();
            }
            worker.join(5000);ok(!worker.isAlive());
            System.out.println("Update handoff: "+checks+" assertions OK (host Android/transport doubles)");
        }finally{try(var files=Files.walk(dir)){for(Path p:files.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    }
}
