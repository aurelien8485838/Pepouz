package fr.pepouz.experimental;
import fr.pepouz.app.TcpTransportAdapter;
import java.io.IOException;
import java.util.function.LongSupplier;

/** Experimental one-shot JNI connection adapter. Owner thread only. No Android wiring.
 * Does not recycle the native socket; caller must stop/recreate the entire engine.
 * FIN handling is deliberately conservative until native end-to-end testing exists. */
public final class NativeTransport implements TcpTransportAdapter.Transport,AutoCloseable {
    private final Thread owner=Thread.currentThread();
    private final TcpTransportAdapter adapter;
    private boolean started, opened, ended;
    public NativeTransport(int family,long seed,TcpTransportAdapter.Queries queries,LongSupplier clock)throws IOException{
        adapter=new TcpTransportAdapter(this,queries,clock);
        if(NativeTcp.start(family,seed)!=0)throw new IOException("Native start");started=true;
    }
    private void check(){if(Thread.currentThread()!=owner||!started)throw new IllegalStateException("Native ownership");}
    public boolean offer(byte[] packet)throws IOException{check();int n=NativeTcp.offer(packet);if(n<0)throw new IOException("Native offer");return n==1;}
    public byte[] take()throws IOException{check();byte[] b=NativeTcp.take();if(b==null)throw new IOException("Native take");return b;}
    public void poll(long millis)throws IOException{
        check();if(NativeTcp.poll(millis)!=0)throw new IOException("Native poll");int state=NativeTcp.state();if(state<0)throw new IOException("Native state");
        if(state==1&&!opened&&!ended){opened=true;adapter.opened(1);}
        if(state>=2&&!ended){ended=true;adapter.closed(1);if(NativeTcp.abort()!=0)throw new IOException("Native abort");}
        if(opened&&!ended)adapter.tick();
    }
    public boolean reply(long connection,long request,byte[] response){check();return adapter.reply(connection,request,response);}
    public byte[] read(long c)throws IOException{check();if(c!=1||ended)throw new IOException("Unknown connection");return NativeTcp.read();}
    public int write(long c,byte[] b)throws IOException{check();if(c!=1||ended)throw new IOException("Unknown connection");return NativeTcp.write(b);}
    public void abort(long c){check();if(c==1){ended=true;NativeTcp.abort();}}
    public void close(){check();try{adapter.closeAll();}finally{started=false;if(NativeTcp.stop()!=0)throw new IllegalStateException("Native stop");}}
}
