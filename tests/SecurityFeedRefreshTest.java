package fr.pepouz.app;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

public final class SecurityFeedRefreshTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("refresh "+checks);checks++;}
    static byte[] data(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    static byte[] sha(byte[] b)throws Exception{return MessageDigest.getInstance("SHA-256").digest(b);}
    static void reject(SecurityFeedRefresh r,InputStream in,int size,byte[] hash)throws Exception{
        FilterIndex prior=r.active();
        try{r.refresh(in,size,hash);throw new AssertionError("accepted invalid refresh");}
        catch(IOException expected){ok(r.active()==prior);}
    }
    public static void main(String[] args)throws Exception{
        SecurityFeedRefresh r=new SecurityFeedRefresh(Set.of("ads.example"),Set.of("safe.bad.example"));
        byte[] a=data("bad.example\n"), b=data("other.example\n"), malformed=data("https://bad.example\n");
        ok(r.active().blocked("ads.example"));ok(!r.active().blocked("bad.example"));
        r.refresh(new ByteArrayInputStream(a),a.length,sha(a));
        ok(r.active().blocked("bad.example"));ok(r.active().blocked("safe.bad.example"));
        reject(r,new ByteArrayInputStream(a),a.length,new byte[32]);
        reject(r,new ByteArrayInputStream(a),a.length+1,sha(a));
        reject(r,new ByteArrayInputStream(a),a.length-1,sha(a));
        reject(r,new ByteArrayInputStream(malformed),malformed.length,sha(malformed));
        reject(r,new ByteArrayInputStream(a),0,sha(a));
        reject(r,new ByteArrayInputStream(a),SecurityDomainFeed.MAX_BYTES+1,sha(a));
        reject(r,new ByteArrayInputStream(a),a.length,new byte[31]);
        reject(r,new ByteArrayInputStream(b){public void close()throws IOException{throw new IOException("close failed");}},b.length,sha(b));
        Thread.currentThread().interrupt();try{reject(r,new ByteArrayInputStream(b),b.length,sha(b));}finally{Thread.interrupted();}
        CountDownLatch entered=new CountDownLatch(1), release=new CountDownLatch(1);
        AtomicReference<Throwable> failure=new AtomicReference<>();
        InputStream slow=new ByteArrayInputStream(b){public synchronized int read(byte[] out,int off,int len){entered.countDown();try{if(!release.await(5,TimeUnit.SECONDS))throw new AssertionError("timeout");}catch(InterruptedException e){throw new AssertionError(e);}return super.read(out,off,len);}};
        byte[] bh=sha(b);Thread t=new Thread(()->{try{r.refresh(slow,b.length,bh);}catch(Throwable e){failure.set(e);}});t.start();
        try{ok(entered.await(5,TimeUnit.SECONDS));ok(r.active().blocked("bad.example"));reject(r,new ByteArrayInputStream(a),a.length,sha(a));}finally{release.countDown();t.join(6000);}
        ok(!t.isAlive());ok(failure.get()==null);ok(r.active().blocked("other.example"));ok(!r.active().blocked("bad.example"));ok(r.active().blocked("ads.example"));
        System.out.println("SecurityFeedRefresh: "+checks+" assertions OK");
    }
}
