package fr.pepouz.app;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/** DNS-only TUN-to-TCP worker. No Android classes; one thread per address family.
 * DNS I/O runs on a bounded resolver pool. No user data is logged. */
public final class TcpVpnWorker implements AutoCloseable {
    public interface Resolve {byte[] resolve(byte[] query)throws IOException;}
    public interface Send {void packet(byte[] packet)throws IOException;}
    private static final int PACKETS=16, REPLIES=8;
    /** The same patience as questions asked over UDP: both wait for the same resolver pool. */
    static final long PATIENCE_MS=4000;
    static long pollDelay(boolean busy,int quiet){return busy?20L:quiet<3?1000L:quiet<5?5000L:15000L;}
    private static final class Reply {
        final long connection,request;final byte[] data;
        Reply(long c,long r,byte[] b){connection=c;request=r;data=b;}
    }
    private final int family;private final MultiTcpTransport.Engine engine;
    private final Executor resolverPool;private final Resolve resolve;private final Send send;
    private final BooleanSupplier running;private final Consumer<Throwable> failed;private final LongSupplier clock;
    private final ArrayBlockingQueue<byte[]> packets=new ArrayBlockingQueue<>(PACKETS);
    private final ArrayBlockingQueue<Reply> replies=new ArrayBlockingQueue<>(REPLIES);
    private final Thread thread;private volatile boolean closed;
    private final Object queueLifecycle=new Object();
    private final WorkerWake wake=new WorkerWake();
    private final Runnable ready;
    private final NetworkDiagnostics stats;private final int channel;
    public TcpVpnWorker(int family,MultiTcpTransport.Engine engine,Executor pool,Resolve resolve,Send send,
                        BooleanSupplier running,Consumer<Throwable> failed,LongSupplier clock){
        this(family,engine,pool,resolve,send,running,failed,clock,new NetworkDiagnostics());
    }
    public TcpVpnWorker(int family,MultiTcpTransport.Engine engine,Executor pool,Resolve resolve,Send send,
                        BooleanSupplier running,Consumer<Throwable> failed,LongSupplier clock,NetworkDiagnostics stats){
        this(family,engine,pool,resolve,send,running,failed,clock,stats,()->{});
    }
    public TcpVpnWorker(int family,MultiTcpTransport.Engine engine,Executor pool,Resolve resolve,Send send,
                        BooleanSupplier running,Consumer<Throwable> failed,LongSupplier clock,NetworkDiagnostics stats,Runnable ready){
        this.ready=java.util.Objects.requireNonNull(ready);
        this.stats=java.util.Objects.requireNonNull(stats);this.channel=NetworkDiagnostics.channel(true,family);
        if(family!=4&&family!=6)throw new IllegalArgumentException("Family");
        this.family=family;this.engine=engine;this.resolverPool=pool;this.resolve=resolve;this.send=send;
        this.running=running;this.failed=failed;this.clock=clock;
        thread=new Thread(this::run,"bp-tcp-"+family);thread.start();
    }
    private boolean alive(){return !closed&&running.getAsBoolean();}
    /** Queue full means packet loss; smoltcp/client retransmission handles it. */
    public boolean offer(byte[] packet,int len){
        if(!alive())return false;
        // A full queue is a deliberate drop. Validate without allocating an owned
        // packet in that case; a racing consumer may free space for the next packet.
        if(packets.remainingCapacity()==0){
            if(TcpIpPacket.family(packet,len)==family&&!closed)stats.dropped(channel);
            return false;
        }
        byte[] plain=TcpIpPacket.normalize(packet,len,family);if(plain==null)return false;
        boolean ok;synchronized(queueLifecycle){if(closed)return false;ok=packets.offer(plain);}
        if(!ok)stats.dropped(channel);else wake.signal();return ok;
    }
    private void submit(long c,long r,byte[] query){
        long queued=clock.getAsLong();
        Runnable task=()->{
            if(!alive())return;byte[] response;
            try{if(clock.getAsLong()-queued>PATIENCE_MS){stats.rejected(channel);throw new IOException("Expired queue");}response=resolve.resolve(query);if(response==null||response.length>65535||!Dns.validResponse(query,response))throw new IOException("Invalid response");}
            catch(IOException|RuntimeException e){response=Dns.error(query,Dns.question(query),2);}
            if(alive())enqueueReply(new Reply(c,r,response)); // bounded; a lost reply expires safely
        };
        try{resolverPool.execute(task);}catch(RejectedExecutionException e){stats.rejected(channel);if(alive())enqueueReply(new Reply(c,r,Dns.error(query,Dns.question(query),2)));}
    }
    private void enqueueReply(Reply r){
        boolean ok;synchronized(queueLifecycle){if(closed)return;ok=replies.offer(r);}
        if(ok)wake.signal();else stats.dropped(channel);
    }
    // Seal before clearing: a producer that passed alive() earlier cannot refill a stopped worker.
    // No callbacks, native I/O, joins or wake monitor acquisition while holding this lock.
    private void seal(){synchronized(queueLifecycle){closed=true;packets.clear();replies.clear();}}
    private void run(){
        try(MultiTcpTransport tcp=new MultiTcpTransport(engine,family,new SecureRandom().nextLong(),this::submit,clock)){
            if(alive())ready.run();
            long origin=clock.getAsLong();boolean busy=false;int quiet=0;
            BooleanSupplier pending=()->!alive()||!packets.isEmpty()||!replies.isEmpty();
            while(alive()&&!Thread.currentThread().isInterrupted()){
                // Native timers retain their 20 ms cadence whenever any slot is not listening.
                // After three quiet cycles, health polls slow to 5 s, then 15 s after five.
                // Only listening slots qualify; queue signals bypass the entire delay.
                wake.await(pending,pollDelay(busy,quiet));
                if(!alive())break;
                boolean work=false;
                byte[] p=packets.poll();
                if(p!=null){work=true;if(!tcp.offer(p))stats.dropped(channel);for(int i=1;i<PACKETS;i++){p=packets.poll();if(p==null)break;if(!tcp.offer(p))stats.dropped(channel);}}
                for(int i=0;i<REPLIES;i++){Reply r=replies.poll();if(r==null)break;work=true;if(!tcp.reply(r.connection,r.request,r.data))stats.dropped(channel);}
                if(!alive())break;
                busy=tcp.poll(Math.max(0,clock.getAsLong()-origin));stats.tcpCycle(family,tcp.activeSessions());
                // Bound the drain as well, even if a native defect reports infinite data.
                for(int i=0;i<PACKETS&&alive();i++){byte[] b=tcp.take();if(b.length==0)break;send.packet(b);busy=true;}
                // Keep the fast follow-up after input, even if all slots are listening.
                busy|=work;quiet=busy?0:Math.min(5,quiet+1);
            }
        }catch(InterruptedException e){Thread.currentThread().interrupt();if(alive())failed.accept(e);}
        catch(IOException|RuntimeException|LinkageError e){if(alive())failed.accept(e);}
        finally{seal();stats.sessions(family,0);}
    }
    public void close(){seal();thread.interrupt();}
    /** Test/diagnostic only: never join a worker on the Android main looper. */
    public boolean awaitStop(long millis)throws InterruptedException{thread.join(millis);return !thread.isAlive();}
}
