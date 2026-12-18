package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;

public final class UpdatePolicyTest {
    private static int checks;
    private static final String V = "1.7.1", TAG = "v" + V, PKG = "fr.bloquepub.app";
    private static final String URL = UpdatePolicy.BASE + TAG + "/" + UpdatePolicy.NAME;
    private static final String DIGEST = "sha256:" + "a".repeat(64);
    private static final Set<String> SIGN = Set.of("cert-A");
    interface Checked { void run() throws Exception; }
    private static void ok(boolean value) { if (!value) throw new AssertionError("Update policy #" + (checks + 1)); checks++; }
    private static void rejected(Checked action) throws Exception {
        try { action.run(); throw new AssertionError("Expected rejection"); } catch (IOException expected) { checks++; }
    }
    private static UpdatePolicy.Release release(String digest, long size) throws IOException {
        return UpdatePolicy.release(TAG, false, false, UpdatePolicy.NAME, "uploaded", URL, digest, size);
    }
    private static boolean identity(UpdatePolicy.Release r, String pkg, String ver, long code, Set<String> sign) {
        return UpdatePolicy.identity(r, PKG, pkg, "1.7.0", ver, 27, code, SIGN, sign);
    }
    public static void main(String[] args) throws Exception {
        UpdatePolicy.Release r = release(DIGEST, 123);
        ok(r.url().equals("https://github.com/aurelien8485838/Pepouze/releases/download/v1.7.1/BloquePub.apk")); ok(r.url().equals(URL)); ok(r.same(UpdatePolicy.receipt(r.receipt().getBytes(StandardCharsets.US_ASCII))));
        ok(r.matchesInstallPath("/update/v1.7.1/"+"a".repeat(64)+"/123/BloquePub.apk"));
        ok(r.matchesInstallPath(UpdatePolicy.receipt(r.receipt().getBytes(StandardCharsets.US_ASCII)).installPath()));
        for(String path:new String[]{null,"/BloquePub.apk","/v1.7.1/"+"a".repeat(64)+"/123/BloquePub.apk",r.installPath().replace("/update/","/other/"),r.installPath()+"?x=1",r.installPath()+"/",r.installPath().replace("v1.7.1","v1.7.2"),r.installPath().replace("/123/","/124/"),r.installPath().replace("/v1","/%761"),r.installPath().replace("a".repeat(64),"b".repeat(64))})ok(!r.matchesInstallPath(path));
        ok(!release("sha256:"+"b".repeat(64),123).matchesInstallPath(r.installPath()));
        ok(!release(DIGEST,124).matchesInstallPath(r.installPath()));
        ok(!r.same(release("sha256:" + "b".repeat(64), 123))); ok(!r.same(release(DIGEST, 124)));
        for (String v : new String[]{null, "", "2.0.", "2.bad.0", "2.0.0.1", "02.0.0", "2.0.-1", "2.0.2147483648", "2.0.0\n", "2.0.+1", "２.０.０"}) {
            ok(!UpdatePolicy.newer(v,"1.7.0")); ok(!UpdatePolicy.newer("3.0.0",v));
        }
        ok(UpdatePolicy.newer("1.10.0","1.9.9")); ok(!UpdatePolicy.newer("1.7.0","1.7.0"));
        Random random = new Random(170);
        for (int i=0;i<10000;i++) {
            int[] a = {random.nextInt(20),random.nextInt(100),random.nextInt(100)};
            int[] b = {random.nextInt(20),random.nextInt(100),random.nextInt(100)};
            String av=a[0]+"."+a[1]+"."+a[2],bv=b[0]+"."+b[1]+"."+b[2];
            ok(UpdatePolicy.newer(av,bv)==(Arrays.compare(a,b)>0));
        }
        for (String d : new String[]{null,"","sha1:"+"a".repeat(64),"sha256:"+"z".repeat(64),DIGEST+"\n",DIGEST+"a"}) rejected(()->release(d,123));
        for (long size : new long[]{-1,0,UpdatePolicy.MAX_APK+1L,Long.MAX_VALUE}) rejected(()->release(DIGEST,size));
        ok(release(DIGEST,UpdatePolicy.MAX_APK).size==UpdatePolicy.MAX_APK);
        for (String url : new String[]{URL+"?x=1", URL+"#a", URL.replace("https:","http:"), URL.replace("Pepouze/releases", "Elsewhere/releases"), URL.replace("Pepouze/releases", "BloquePub/releases"), URL.replace("Pepouze/releases", "pepouze/releases"), URL.replace("github.com/", "github.com.evil.example/"), URL.replace("aurelien8485838/", "other/"), URL.replace("Pepouze/releases", "Pepouze%2Freleases"), "https://evil.example/"+UpdatePolicy.NAME})
            rejected(()->UpdatePolicy.release(TAG,false,false,UpdatePolicy.NAME,"uploaded",url,DIGEST,123));
        rejected(()->UpdatePolicy.release(TAG,true,false,UpdatePolicy.NAME,"uploaded",URL,DIGEST,123));
        rejected(()->UpdatePolicy.release(TAG,false,true,UpdatePolicy.NAME,"uploaded",URL,DIGEST,123));
        rejected(()->UpdatePolicy.release(TAG,false,false,"other.apk","uploaded",URL,DIGEST,123));
        rejected(()->UpdatePolicy.release(TAG,false,false,UpdatePolicy.NAME,"new",URL,DIGEST,123));
        ok(UpdatePolicy.eligible(PKG,"1.7.0"));
        for(String pkg:new String[]{null,"",PKG+".experimental",PKG+".debug","other"})ok(!UpdatePolicy.eligible(pkg,"1.7.0"));
        for(String ver:new String[]{null,"", "1.7.0-experimental", "1.7.0-beta", "v1.7.0"})ok(!UpdatePolicy.eligible(PKG,ver));
        ok(!UpdatePolicy.identity(r,PKG+".experimental",PKG+".experimental","1.7.0",V,27,28,SIGN,SIGN));
        ok(identity(r,PKG,V,28,SIGN));
        ok(!identity(r,"other",V,28,SIGN)); ok(!identity(r,PKG,"1.7.2",29,SIGN));
        ok(!identity(r,PKG,V,27,SIGN)); ok(!identity(r,PKG,V,26,SIGN));
        ok(!identity(r,PKG,V,28,Set.of("cert-B"))); ok(!identity(r,PKG,V,28,Set.of("cert-A","cert-B")));
        ok(!identity(r,PKG,V,28,Set.of())); ok(!identity(r,PKG,V,28,null));
        ok(!UpdatePolicy.identity(r,PKG,PKG,V,V,27,28,SIGN,SIGN));
        ok(!UpdatePolicy.identity(r,PKG,PKG,"1.8.0",V,27,28,SIGN,SIGN));
        ok(!UpdatePolicy.identity(r,PKG,PKG,"1.7.0",V,27,28,Set.of(),Set.of()));
        for(String receipt:new String[]{"",r.receipt()+"extra",r.receipt().replace("123","0"),r.receipt().replace("123","00123"),r.receipt().replace("123","9999999"),r.receipt().replace("1.7.1","1.7.1."),"x".repeat(257)})
            rejected(()->UpdatePolicy.receipt(receipt.getBytes(StandardCharsets.US_ASCII)));
        UpdatePolicy.Release later = UpdatePolicy.release("v1.7.2",false,false,UpdatePolicy.NAME,"uploaded",
                UpdatePolicy.BASE+"v1.7.2/"+UpdatePolicy.NAME,DIGEST,123);
        UpdatePolicy.checkPending(null,r); ok(true);
        UpdatePolicy.checkPending(r,r); ok(true);
        UpdatePolicy.checkPending(r,later); ok(true);
        rejected(()->UpdatePolicy.checkPending(later,r));
        rejected(()->UpdatePolicy.checkPending(r,release("sha256:"+"b".repeat(64),123)));
        rejected(()->UpdatePolicy.checkPending(r,release(DIGEST,124)));
        rejected(()->UpdatePolicy.checkPending(r,null));
        File file=Files.createTempFile("pepouze-update-test", ".apk").toFile();
        try {
            byte[] data=new byte[8193];random.nextBytes(data);Files.write(file.toPath(),data);
            StringBuilder digest=new StringBuilder("sha256:");for(byte b:MessageDigest.getInstance("SHA-256").digest(data)) digest.append(String.format(Locale.ROOT,"%02x",b&255));
            UpdatePolicy.Release good=release(digest.toString(),data.length);
            ok(UpdatePolicy.matches(file,good)); ok(!UpdatePolicy.matches(file,r));
            data[0]^=1;Files.write(file.toPath(),data);ok(!UpdatePolicy.matches(file,good));
            data[0]^=1;Files.write(file.toPath(),Arrays.copyOf(data,data.length-1));ok(!UpdatePolicy.matches(file,good));
            Files.write(file.toPath(),Arrays.copyOf(data,data.length+1));ok(!UpdatePolicy.matches(file,good));
            Files.write(file.toPath(),data);Thread.currentThread().interrupt();
            try{rejected(()->UpdatePolicy.matches(file,good));}finally{Thread.interrupted();}
            ok(UpdatePolicy.matches(file,good));
            Files.delete(file.toPath());ok(!UpdatePolicy.matches(file,good));
        }finally{Files.deleteIfExists(file.toPath());}
        System.out.println("Update policy: "+checks+" assertions OK; 10000 differential version comparisons");
    }
}
