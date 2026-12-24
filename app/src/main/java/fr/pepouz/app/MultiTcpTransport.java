package fr.pepouz.app;
import java.io.IOException;
import java.util.function.LongSupplier;

/** Maps native socket slots to monotonically increasing identities. Owner thread only. */
public final class MultiTcpTransport implements TcpTransportAdapter.Transport,AutoCloseable {
    public static final int SLOTS=4;
    public interface Engine {
        int start(int family,long seed); int stop(); int offer(byte[] packet); int poll(long millis);
        byte[] take(); int state(int slot); byte[] read(int slot); int write(int slot,byte[] chunk);
        int abort(int slot); int relisten(int slot); int finish(int slot);
    }
    public static Engine nativeEngine(){return new Engine(){
        public int start(int f,long s){return MultiTcp.start(f,s);}public int stop(){return MultiTcp.stop();}
        public int offer(byte[] p){return MultiTcp.offer(p);}public int poll(long m){return MultiTcp.poll(m);}
        public byte[] take(){return MultiTcp.take();}public int state(int s){return MultiTcp.state(s);}
        public byte[] read(int s){return MultiTcp.read(s);}public int write(int s,byte[] b){return MultiTcp.write(s,b);}
        public int abort(int s){return MultiTcp.abort(s);}public int relisten(int s){return MultiTcp.relisten(s);}
        public int finish(int s){return MultiTcp.finish(s);}
    };}
    private final Engine engine; private final Thread owner=Thread.currentThread();
    private final TcpTransportAdapter adapter; private final long[] ids=new long[SLOTS];
    private long next; private boolean closed;
    public MultiTcpTransport(Engine engine,int family,long seed,TcpTransportAdapter.Queries queries,LongSupplier clock)throws IOException{
        this.engine=java.util.Objects.requireNonNull(engine);adapter=new TcpTransportAdapter(this,queries,clock);
        if(engine.start(family,seed)!=0)throw new IOException("Native start");
    }
    private void check(){if(closed||Thread.currentThread()!=owner)throw new IllegalStateException("Native ownership");}
    private int slot(long id)throws IOException{check();for(int i=0;i<SLOTS;i++)if(ids[i]==id&&id>0)return i;throw new IOException("Unknown native connection");}
    public boolean offer(byte[] p)throws IOException{check();int n=engine.offer(p);if(n<0||n>1)throw new IOException("Native offer");return n==1;}
    public byte[] take()throws IOException{check();byte[] b=engine.take();if(b==null||b.length>1500)throw new IOException("Native output");return b;}
    /** Poll first to flush resets from the preceding cycle, then recycle closed slots. */
    public boolean poll(long now)throws IOException{
        check();if(engine.poll(now)!=0)throw new IOException("Native poll");boolean busy=false;
        for(int s=0;s<SLOTS;s++){
            int state=engine.state(s);if(state<0||state>4)throw new IOException("Native state");
            if(state==3){if(ids[s]!=0){adapter.closed(ids[s]);ids[s]=0;}if(engine.relisten(s)!=0)throw new IOException("Native relisten");continue;}
            if(state==0){if(ids[s]!=0){adapter.closed(ids[s]);ids[s]=0;}continue;}
            busy=true;
            if((state==1||state==2)&&ids[s]==0){if(next==Long.MAX_VALUE)throw new IOException("IDs exhausted");ids[s]=++next;adapter.opened(ids[s]);}
        }
        adapter.tick();
        // CLOSE_WAIT can still carry DNS data; only close after all input and
        // pending response are consumed. Incomplete frames are aborted.
        for(int s=0;s<SLOTS;s++)if(ids[s]!=0){
            int state=engine.state(s);if(state<0||state>4)throw new IOException("Native state");
            if(state!=2)continue;
            long id=ids[s];
            if(adapter.truncatedAtEof(id)){adapter.closed(id);abort(id);}
            else if(adapter.canFinish(id)){adapter.closed(id);ids[s]=0;if(engine.finish(s)!=0)throw new IOException("Native FIN");}
        }
        return busy;
    }
    public int activeSessions(){check();int n=0;for(long id:ids)if(id!=0)n++;return n;}
    public boolean reply(long c,long r,byte[] b){check();return adapter.reply(c,r,b);}
    public byte[] read(long c)throws IOException{return engine.read(slot(c));}
    public int write(long c,byte[] b)throws IOException{return engine.write(slot(c),b);}
    public void abort(long c){try{int s=slot(c);ids[s]=0;if(engine.abort(s)!=0)throw new IllegalStateException("Native abort");}catch(IOException ignored){}}
    public void close(){check();try{adapter.closeAll();}finally{closed=true;if(engine.stop()!=0)throw new IllegalStateException("Native stop");}}
}
