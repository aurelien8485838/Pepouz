package fr.bloquepub.app;

import java.io.IOException;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.function.LongSupplier;

/** Production DNS stream adapter. Owned by one event-loop thread; no I/O or native pointers.
 * IDs are never reused during the lifetime of this instance. One pending request per session.
 * Transport must stop feeding while a reply is pending; surplus bytes are held by the adapter.
 */
public final class TcpSessions {
    public static final int MAX_SESSIONS=8, MAX_MESSAGE=65535;
    private final Map<Long,Session> sessions=new HashMap<>();
    private final LongSupplier clock;
    private final Thread owner=Thread.currentThread();
    private long next=1;
    private static final long IDLE_MS=10000, REQUEST_MS=15000;
    private static final class Session {
        final TcpDnsFraming framing=new TcpDnsFraming(MAX_MESSAGE);
        long touched, started; long partialSince=-1; byte[] pending;
        Session(long now){touched=now;}
    }
    public TcpSessions(LongSupplier clock){this.clock=java.util.Objects.requireNonNull(clock);}
    private void check(){if(Thread.currentThread()!=owner)throw new IllegalStateException("event loop ownership");}
    public boolean contains(long id){check();return sessions.containsKey(id);}
    public void touch(long id)throws IOException{check();get(id).touched=clock.getAsLong();}
    public int size(){check();return sessions.size();}
    public long open() throws IOException {
        check();expire();if(sessions.size()>=MAX_SESSIONS||next==Long.MAX_VALUE)throw new IOException("Session limit");
        long id=next++;sessions.put(id,new Session(clock.getAsLong()));return id;
    }
    private Session get(long id)throws IOException {Session s=sessions.get(id);if(s==null)throw new IOException("Unknown session");return s;}
    public void close(long id){check();sessions.remove(id);}
    public void closeAll(){check();sessions.clear();}
    public void expire(){check();long now=clock.getAsLong();Iterator<Session> it=sessions.values().iterator();while(it.hasNext()){Session s=it.next();if(s.pending!=null?now-s.started>=REQUEST_MS:(now-s.touched>=IDLE_MS||(s.partialSince>=0&&now-s.partialSince>=REQUEST_MS)))it.remove();}}
    /** Returns a copy of the complete query, or null until framing is complete. */
    public byte[] feed(long id,byte[] chunk)throws IOException {
        return feed(id,chunk,0,chunk==null?0:chunk.length);
    }
    /** Consume only the requested range; framing owns its accumulated bytes. */
    byte[] feed(long id,byte[] chunk,int offset,int count)throws IOException {
        check();expire();Session s=get(id);
        try {
            if(chunk==null||offset<0||count<0||count>4096||offset>chunk.length-count||s.pending!=null)throw new IOException("Invalid chunk or backpressure");
            if(count>0&&s.framing.atBoundary())s.partialSince=clock.getAsLong();
            s.framing.feed(chunk,offset,count,msg->{if(s.pending!=null||Dns.question(msg)==null)throw new IOException("Invalid or pipelined query");s.pending=msg;s.started=clock.getAsLong();});
            if(s.pending!=null&&!s.framing.atBoundary())throw new IOException("Pipelined partial query");
            if(s.framing.atBoundary())s.partialSince=-1;
            if(count>0)s.touched=clock.getAsLong();return s.pending==null?null:s.pending.clone();
        }catch(IOException|RuntimeException e){close(id);throw e;}
    }
    public byte[] reply(long id,byte[] response)throws IOException {
        check();expire();Session s=get(id);
        if(s.pending==null||response==null||response.length>MAX_MESSAGE||!Dns.validResponse(s.pending,response)){close(id);throw new IOException("Invalid response");}
        byte[] frame=TcpDnsFraming.encode(response);s.pending=null;s.touched=clock.getAsLong();return frame;
    }
    public int bytesNeeded(long id)throws IOException{check();return get(id).framing.bytesNeeded();}
    public boolean atBoundary(long id){check();Session s=sessions.get(id);return s!=null&&s.pending==null&&s.framing.atBoundary();}
    public void eof(long id)throws IOException{check();Session s=get(id);try{s.framing.endOfStream();if(s.pending!=null)throw new IOException("Request pending at EOF");}finally{close(id);}}
}
