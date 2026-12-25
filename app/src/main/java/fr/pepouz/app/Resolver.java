package fr.pepouz.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Network- and rule-generation-scoped cache and bounded outage circuit. No network I/O under lock. */
public final class Resolver {
    public interface Upstream {byte[] resolve(byte[] query)throws IOException;default void networkChanged(){}default boolean weakened(){return false;}}
    static final class RulesChangedException extends IOException {
        RulesChangedException(){super("Règles DNS modifiées");}
    }
    private final DnsCache cache;
    private volatile NetworkDiagnostics diagnostics;
    public synchronized void diagnostics(NetworkDiagnostics d){diagnostics=d;cache.reportOccupancy(d);}
    private final Upstream upstream;
    private final LongSupplier clock;
    private long epoch, firstFailure=-1, retryAt;
    private final Supplier<Object> rulesGeneration;
    private Object cachedGeneration;
    private int failures;
    private long lastCacheSweep;
    // Not even the address of a service can be found: the phone is without a network, the services are not at fault.
    // Android remembers that failure for two seconds, past the return of the network: look again soon.
    private static final long NOWHERE_MS=1000;
    // One attempt at a time, itself up to eight seconds long. The pause between two of them used to grow to forty seconds:
    // after a tunnel or a lift, the phone had its network back and still no name for all that time. Never more than five now.
    private static long retryDelay(int failures){return Math.min(5000L,1000L << Math.min(3,Math.max(0,failures-3)));}
    private Object probe; // identity of the current recovery attempt, under monitor
    public Resolver(Upstream upstream,LongSupplier clock){this(upstream,clock,()->null);}
    Resolver(Upstream upstream,LongSupplier clock,Supplier<Object> rulesGeneration){this.upstream=upstream;this.clock=clock;this.rulesGeneration=java.util.Objects.requireNonNull(rulesGeneration);cache=new DnsCache(256,512*1024,clock);}
    // Under resolver monitor. A policy change invalidates answers, not network health.
    private Object syncRules(){Object current=rulesGeneration.get();if(current!=cachedGeneration){cachedGeneration=current;cache.clear();cache.reportOccupancy(diagnostics);}return current;}
    private void requireCurrentRules(Object expected)throws RulesChangedException {
        if(expected!=syncRules())throw new RulesChangedException();
    }
    private volatile Upstream nearby;
    /** Resolver of the user's own network, for the closed list of {@link LocalNames} only. */
    void nearby(Upstream own){nearby=own;}
    /** Never cached, and no evidence about the health of the public services. */
    private byte[] resolveNearby(Upstream own,byte[] q,Dns.Question question,Object expectedGeneration,boolean bound)throws IOException{
        synchronized(this){Object policy=syncRules();if(bound&&policy!=expectedGeneration)throw new RulesChangedException();}
        byte[] r=own.resolve(q);
        if(!Dns.validResponse(q,r,question))throw new IOException("Réponse DNS invalide");
        return r;
    }
    /** Rejected alias semantics must not trap retries behind a positive cache entry.
     * This is a conservative eviction, not evidence of an upstream outage. */
    synchronized void discardRejectedAnswer(byte[] q,Object expectedGeneration){
        if(syncRules()==expectedGeneration){cache.discard(q);cache.reportOccupancy(diagnostics);}
    }
    private void reset(){failures=0;firstFailure=-1;retryAt=0;probe=null;}
    public synchronized void networkChanged(){epoch++;upstream.networkChanged();cache.clear();cache.reportOccupancy(diagnostics);reset();}
    public synchronized boolean isHealthy(){return failures==0;}
    /** Only the backup service has been answering for more than a minute. */
    boolean weakened(){return upstream.weakened();}
    /** Existing service watchdog only; no wakeup or disk/network work added. */
    synchronized boolean healthTick(){
        long now=clock.getAsLong();
        if(now<lastCacheSweep||now-lastCacheSweep>=60000){
            lastCacheSweep=now;cache.pruneExpired(diagnostics);
        }
        return failures==0;
    }
    public synchronized boolean prolongedOutage(){return failures>=3&&firstFailure>=0&&clock.getAsLong()-firstFailure>=30000;}
    public byte[] resolve(byte[] q)throws IOException{return resolve(q,null,false);}
    /** Bind the network/cache operation to the exact snapshot used for the initial policy decision. */
    byte[] resolve(byte[] q,Object expectedGeneration)throws IOException{return resolve(q,expectedGeneration,true);}
    private static final long REPLAY_MS=4000;
    /** The question failed on a network the phone has left meanwhile. */
    private static final class NetworkLeftException extends IOException {NetworkLeftException(Throwable e){super("Réseau modifié",e);}}
    /** A question caught by a change of network is asked once more, on the new one. */
    private byte[] resolve(byte[] q,Object expectedGeneration,boolean bound)throws IOException{
        try{return resolveOnce(q,expectedGeneration,bound);}
        catch(NetworkLeftException again){return resolveOnce(q,expectedGeneration,bound);}
    }
    private byte[] resolveOnce(byte[] q,Object expectedGeneration,boolean bound)throws IOException{
        if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
        Upstream own=nearby;
        if(own!=null){Dns.Question question=Dns.question(q);if(question!=null&&LocalNames.contains(question.name))return resolveNearby(own,q,question,expectedGeneration,bound);}
        long current; Object policy, attempt;
        synchronized(this){current=epoch;policy=syncRules();if(bound&&policy!=expectedGeneration)throw new RulesChangedException();byte[] hit=cache.get(q,diagnostics);requireCurrentRules(policy);if(hit!=null)return hit;
            boolean probing=failures>=3;
            if(probing&&(probe!=null||clock.getAsLong()<retryAt))throw new IOException("Résolveurs temporairement indisponibles");
            attempt=probing?new Object():null;
            if(attempt!=null)probe=attempt;
        }
        byte[] r;Dns.Question validated;long started=clock.getAsLong();boolean valid=false;NetworkDiagnostics observed=diagnostics;
        try{r=upstream.resolve(q);if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            // The upstream boundary is still validated independently (including query).
            // Cache admission reuses this local proof, not data supplied by upstream.
            validated=Dns.question(q);
            if(!Dns.validResponse(q,r,validated))throw new IOException("Réponse DNS invalide");valid=true;}
        catch(IOException | RuntimeException e){
            // Explicit I/O cancellation can arrive without a surviving interrupt flag.
            // A socket timeout, by contrast, is evidence of transport failure.
            boolean cancelled=Thread.currentThread().isInterrupted()||e instanceof InterruptedIOException&&!(e instanceof SocketTimeoutException);
            boolean left=false;
            synchronized(this){if(current==epoch){if(attempt!=null&&probe==attempt)probe=null;if(!cancelled){long now=clock.getAsLong();if(failures==0)firstFailure=now;failures=Math.min(100,failures+1);if(failures>=3)retryAt=now+(e instanceof java.net.UnknownHostException?NOWHERE_MS:retryDelay(failures));}}
                else left=!cancelled&&clock.getAsLong()-started<=REPLAY_MS;}
            if(cancelled){if(e instanceof InterruptedIOException)throw (InterruptedIOException)e;throw new InterruptedIOException("Résolution annulée");}
            if(left)throw new NetworkLeftException(e);
            throw new IOException("Échec de résolution",e);
        }
        finally{if(observed!=null)observed.upstream(valid,Math.max(0,clock.getAsLong()-started));}
        synchronized(this){requireCurrentRules(policy);
            // Authenticated and complete, but obtained on the network just left: it serves this question only.
            if(current!=epoch){if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();return r;}
            if(Thread.currentThread().isInterrupted()){if(attempt!=null&&probe==attempt)probe=null;throw new InterruptedIOException();}reset();requireCurrentRules(policy);cache.putValidated(q,r,validated);cache.reportOccupancy(diagnostics);requireCurrentRules(policy);}return r;
    }
}
