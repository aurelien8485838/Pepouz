package fr.bloquepub.app;

/** Process-wide advertising decision count, in total and for each of the last seven days. No domains, query records or disk I/O
 * on the DNS path. Only one checkpoint can be queued or writing at a time. */
final class AdvertisingCounter {
    static final long UNAVAILABLE = -1;
    static final long CHECKPOINT_DELAY_MS = 15000;
    static final long RETRY_DELAY_MS = 60000;
    static final long MAX_RETRY_DELAY_MS = 900000;
    interface Store {
        long load();boolean save(long value);
        /** The week is written together with the total, in one operation. */
        default String loadWeek(){return "";}
        default boolean save(long value,String week){return save(value);}
    }
    interface Cancellation { void cancel(); }
    /** Must defer execution to a worker, never invoke the task inline. */
    interface Scheduler { Cancellation schedule(Runnable task,long delayMs); }

    private final Store store;
    private final Scheduler scheduler;
    private final java.util.function.LongSupplier today;
    private final DayCounts days;
    private long total, persisted;
    private Object token;
    private Cancellation pending;
    private boolean writing, storageHealthy;
    private long retryDelay=RETRY_DELAY_MS;

    AdvertisingCounter(Store store,Scheduler scheduler){this(store,scheduler,()->0);}
    /** @param today the current local day as a number, cheap enough for every count. */
    AdvertisingCounter(Store store,Scheduler scheduler,java.util.function.LongSupplier today) {
        this.store=store;this.scheduler=scheduler;this.today=today;
        String week;
        try{week=store.loadWeek();}catch(RuntimeException unavailable){week="";}
        days=DayCounts.read(week,today.getAsLong());
        long initial;
        try{initial=store.load();}catch(RuntimeException unavailable){initial=UNAVAILABLE;}
        total=persisted=initial<0?UNAVAILABLE:initial;
        storageHealthy=total>=0;
    }
    synchronized long total(){return total;}
    /** Oldest day first, today last; DayCounts.UNKNOWN before the count began. */
    synchronized long[] week(){return days.week(today.getAsLong());}
    synchronized boolean storageHealthy(){return storageHealthy;}

    synchronized void record(){
        if(total<0||total==Long.MAX_VALUE)return;
        total++;days.record(today.getAsLong());
        scheduleLocked(storageHealthy?CHECKPOINT_DELAY_MS:retryDelay);
    }

    /** Best effort on orderly tunnel shutdown. It never waits on disk or DNS workers. */
    synchronized void checkpointSoon(){
        if(writing||total<0||total==persisted)return;
        if(pending!=null){
            // Do not bypass the retry backoff on frequent tunnel recovery/shutdown.
            if(!storageHealthy)return;
            // Invalidate before cancelling: a dequeued task may already be waiting for this lock.
            Cancellation old=pending;token=null;pending=null;
            old.cancel();
        }
        scheduleLocked(0);
    }

    private void scheduleLocked(long delay){
        if(writing||pending!=null||total<0||total==persisted)return;
        Object next=new Object();token=next;
        try{pending=scheduler.schedule(()->flush(next),delay);}
        catch(RuntimeException rejected){token=null;pending=null;storageHealthy=false;}
    }

    private void flush(Object expected){
        final long snapshot;final String week;
        synchronized(this){
            if(token!=expected)return;
            token=null;pending=null;writing=true;snapshot=total;week=days.text();
        }
        boolean saved=false;
        try{saved=store.save(snapshot,week);}catch(RuntimeException unavailable){/* keep the count in memory */}
        synchronized(this){
            if(saved){persisted=snapshot;retryDelay=RETRY_DELAY_MS;}
            storageHealthy=saved;writing=false;
            // A concurrent DNS decision may have advanced the total while the disk was busy.
            long delay=saved?CHECKPOINT_DELAY_MS:retryDelay;
            if(!saved)retryDelay=Math.min(MAX_RETRY_DELAY_MS,retryDelay*2);
            scheduleLocked(delay);
        }
    }
}
