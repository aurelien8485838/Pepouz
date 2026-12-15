package fr.bloquepub.app;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/** Production event-loop adapter. A transport slot must carry a unique connection
 * identity (not a reusable socket index). Resolution is asynchronous; late replies
 * are rejected. No Android or JNI dependency in this class. */
public final class TcpTransportAdapter {
    public interface Transport {
        byte[] read(long connection) throws IOException;
        int write(long connection, byte[] chunk) throws IOException;
        void abort(long connection);
    }
    public interface Queries { void submit(long connection, long request, byte[] query) throws IOException; }
    private static final int CHUNK=4096;
    private final Thread owner=Thread.currentThread();
    private final Transport transport;
    private final Queries queries;
    private final LongSupplier clock;
    private final TcpSessions sessions;
    private final Map<Long,State> active=new HashMap<>();
    private long highest, nextRequest;
    private final long[] iterationIds=new long[TcpSessions.MAX_SESSIONS];
    private boolean iterating;
    private long[] acquireIds(){
        if(iterating)return new long[TcpSessions.MAX_SESSIONS];
        iterating=true;return iterationIds;
    }
    private void releaseIds(long[] ids){if(ids==iterationIds)iterating=false;}
    private int snapshotIds(long[] ids){int n=0;for(long c:active.keySet())ids[n++]=c;return n;}
    private static final class State {
        final long id; long deadline, request; boolean waiting, drained; byte[] output, input; int offset, inputOffset;
        State(long id){this.id=id;}
    }
    public TcpTransportAdapter(Transport transport,Queries queries,LongSupplier clock){
        this.transport=java.util.Objects.requireNonNull(transport);this.queries=java.util.Objects.requireNonNull(queries);this.clock=java.util.Objects.requireNonNull(clock);sessions=new TcpSessions(clock);
    }
    private void check(){if(Thread.currentThread()!=owner)throw new IllegalStateException("event loop ownership");}
    public boolean opened(long connection){
        check();if(connection<=highest||connection<=0)return false;highest=connection;
        try{active.put(connection,new State(sessions.open()));return true;}catch(IOException e){transport.abort(connection);return false;}
    }
    public void closed(long connection){check();State s=active.remove(connection);if(s!=null)sessions.close(s.id);}
    private void abort(long connection){closed(connection);transport.abort(connection);}
    public void tick(){
        check();if(active.isEmpty())return;
        sessions.expire();
        long[] ids=acquireIds();
        try{int count=snapshotIds(ids);
        for(int i=0;i<count;i++){
            long c=ids[i];State s=active.get(c);if(s==null)continue;
            try{
                if(!sessions.contains(s.id)||((s.waiting||s.output!=null)&&clock.getAsLong()>=s.deadline)){abort(c);continue;}
                if(s.output!=null){int n=Math.min(CHUNK,s.output.length-s.offset);int written=transport.write(c,Arrays.copyOfRange(s.output,s.offset,s.offset+n));
                    if(written<0||written>n)throw new IOException("Invalid write count");s.offset+=written;
                    if(s.offset==s.output.length){s.output=null;s.offset=0;sessions.touch(s.id);}continue;}
                if(s.waiting)continue;
                // Retain at most one CHUNK of surplus; one in-flight DNS query per socket.
                // Leave subsequent data in the TCP receive window until the reply is sent.
                if(s.input==null){byte[] chunk=transport.read(c);if(chunk==null||chunk.length>CHUNK)throw new IOException("Invalid read");
                    s.drained=chunk.length==0;if(s.drained)continue;s.input=chunk;s.inputOffset=0;}
                while(s.input!=null&&!s.waiting){
                    int n=Math.min(sessions.bytesNeeded(s.id),s.input.length-s.inputOffset);
                    if(n<=0)throw new IOException("Invalid framing progress");
                    byte[] query=sessions.feed(s.id,s.input,s.inputOffset,n);s.inputOffset+=n;
                    if(s.inputOffset==s.input.length){s.input=null;s.inputOffset=0;}
                    if(query!=null){s.waiting=true;s.deadline=clock.getAsLong()+15000;if(nextRequest==Long.MAX_VALUE)throw new IOException("Request IDs exhausted");s.request=++nextRequest;queries.submit(c,s.request,query);}
                }
            }catch(IOException|RuntimeException e){abort(c);}
        }
        }finally{releaseIds(ids);}
    }
    public boolean reply(long connection,long request,byte[] response){
        check();State s=active.get(connection);if(s==null||!s.waiting||s.request!=request)return false;
        try{if(clock.getAsLong()>=s.deadline)throw new IOException("Expired reply");s.output=sessions.reply(s.id,response);s.waiting=false;s.offset=0;s.deadline=clock.getAsLong()+10000;return true;}
        catch(IOException|RuntimeException e){abort(connection);return false;}
    }
    public boolean canFinish(long connection){check();State s=active.get(connection);return s!=null&&s.input==null&&s.drained&&!s.waiting&&s.output==null&&sessions.atBoundary(s.id);}
    /** Only after native CLOSE_WAIT: an empty read proves no more input can arrive. */
    public boolean truncatedAtEof(long connection){check();State s=active.get(connection);return s!=null&&s.input==null&&s.drained&&!s.waiting&&s.output==null&&!sessions.atBoundary(s.id);}
    public void closeAll(){check();if(active.isEmpty())return;long[] ids=acquireIds();try{int count=snapshotIds(ids);for(int i=0;i<count;i++)abort(ids[i]);}finally{releaseIds(ids);}}
}
