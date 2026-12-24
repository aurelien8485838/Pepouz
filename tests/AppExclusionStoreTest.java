package fr.pepouz.app;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class AppExclusionStoreTest {
    static int n;
    static void ok(boolean b){n++;if(!b)throw new AssertionError("case "+n);}
    public static void main(String[] args)throws Exception{
        Set<String> a=Set.of("a"), b=Set.of("b"), c=Set.of("c");
        Set<String> mutable=new HashSet<>(a);
        AppExclusionStore store=new AppExclusionStore(mutable);
        mutable.clear();ok(store.current().equals(a));
        try{store.current().clear();throw new AssertionError();}catch(UnsupportedOperationException expected){n++;}
        List<Set<String>> writes=new ArrayList<>();
        ok(!store.save(a,b,v->{writes.add(v);return false;}));
        ok(store.current().equals(a));ok(writes.equals(List.of(b)));
        ok(!store.save(a,b,v->{throw new IllegalStateException();}));ok(store.current().equals(a));
        ok(store.save(a,b,v->true));ok(store.current().equals(b));
        ok(!store.save(a,c,v->{throw new AssertionError("stale write");}));ok(store.current().equals(b));
        CountDownLatch entered=new CountDownLatch(1), release=new CountDownLatch(1);
        AtomicBoolean result=new AtomicBoolean();
        Thread t=new Thread(()->result.set(store.save(b,c,v->{entered.countDown();try{return release.await(5,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();return false;}})));
        t.start();try{ok(entered.await(5,TimeUnit.SECONDS));ok(store.current().equals(b));}finally{release.countDown();}
        t.join(5000);ok(!t.isAlive());ok(result.get());ok(store.current().equals(c));
        ok(store.save(c,Collections.emptySet(),v->true));ok(store.current().isEmpty());
        System.out.println("App exclusion store: "+n+" assertions OK");
    }
}
