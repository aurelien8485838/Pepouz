package fr.pepouz.app;
import java.util.*;
public final class JobRunsTest {
    static int checks;static void ok(boolean b){checks++;if(!b)throw new AssertionError("JobRuns #"+checks);}
    public static void main(String[] a){
        // The very order observed on Android 15: start, replacement, then the late order to stop.
        JobRuns<String> r=new JobRuns<>();ok(r.oldest(11)==null);
        r.started(11,"old");r.started(12,"other");r.started(11,"new");
        ok("old".equals(r.oldest(11)));ok("old".equals(r.oldest(11)));ok(r.replaced(11)&&!r.replaced(12)&&!r.replaced(99));
        ok(!r.ended(11,"old"));ok("new".equals(r.oldest(11))&&!r.replaced(11));ok(r.ended(11,"new"));ok(r.oldest(11)==null);
        ok("other".equals(r.oldest(12)));ok(!r.ended(11,"unknown")&&!r.ended(12,"unknown"));ok("other".equals(r.oldest(12)));
        // The recent one may end first; the old one then still ends, and says nothing.
        r.started(13,"a");r.started(13,"b");ok(r.ended(13,"b"));ok("a".equals(r.oldest(13)));ok(r.ended(13,"a"));
        r.started(1,"x");r.started(1,"y");List<String> all=r.clear();ok(all.size()==3&&all.containsAll(Arrays.asList("other","x","y")));ok(r.oldest(1)==null&&r.clear().isEmpty());
        System.out.println("JobRunsTest "+checks+" checks");
    }
}
