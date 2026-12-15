package fr.bloquepub.app;
import java.io.IOException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

public final class TcpSessionsTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
    interface Checked {void run()throws Exception;}
    static void fails(Checked c)throws Exception {try{c.run();throw new AssertionError("expected IOException");}catch(IOException e){checks++;}}
    static byte[] query(){return new byte[]{1,2,1,0,0,1,0,0,0,0,0,0,1,97,0,0,1,0,1};}
    public static void main(String[] args)throws Exception {
        AtomicLong clock=new AtomicLong();TcpSessions s=new TcpSessions(clock::get);byte[] q=query(),frame=TcpDnsFraming.encode(q),r=Dns.error(q,Dns.question(q),3);
        long a=s.open();ok(s.size()==1);ok(s.feed(a,Arrays.copyOf(frame,1))==null);ok(Arrays.equals(q,s.feed(a,Arrays.copyOfRange(frame,1,frame.length))));ok(Arrays.equals(TcpDnsFraming.encode(r),s.reply(a,r)));ok(s.size()==1);s.eof(a);ok(s.size()==0);
        long b=s.open();ok(b>a);fails(()->s.feed(a,frame));ok(Arrays.equals(q,s.feed(b,frame)));byte[] bad=r.clone();bad[0]++;fails(()->s.reply(b,bad));ok(s.size()==0);
        long c=s.open();s.feed(c,frame);fails(()->s.feed(c,frame));ok(s.size()==0);
        long d=s.open();byte[] doubleFrame=new byte[frame.length*2];System.arraycopy(frame,0,doubleFrame,0,frame.length);System.arraycopy(frame,0,doubleFrame,frame.length,frame.length);fails(()->s.feed(d,doubleFrame));ok(s.size()==0);
        long e=s.open();fails(()->s.feed(e,new byte[4097]));ok(s.size()==0);
        long f=s.open();s.feed(f,new byte[]{0});fails(()->s.eof(f));ok(s.size()==0);
        long g=s.open();s.feed(g,frame);clock.set(14999);s.expire();ok(s.size()==1);clock.set(15000);s.expire();ok(s.size()==0);fails(()->s.reply(g,r));
        long h=s.open();clock.set(25000);s.expire();ok(s.size()==0);fails(()->s.feed(h,frame));
        for(int i=0;i<8;i++)s.open();ok(s.size()==8);fails(()->s.open());s.closeAll();ok(s.size()==0);
        AtomicReference<Throwable> error=new AtomicReference<>();Thread t=new Thread(()->{try{s.open();}catch(Throwable x){error.set(x);}});t.start();t.join();ok(error.get() instanceof IllegalStateException);
        long j=s.open();byte[] part=Arrays.copyOf(frame,frame.length+1);fails(()->s.feed(j,part));ok(s.size()==0);
        long k=s.open();byte[] copied=s.feed(k,frame);copied[0]++;ok(Arrays.equals(TcpDnsFraming.encode(r),s.reply(k,r)));s.closeAll();
        long slow=s.open();s.feed(slow,new byte[]{0});clock.addAndGet(9000);s.feed(slow,new byte[]{100});clock.addAndGet(6000);s.expire();ok(s.size()==0);
        for(int split=0;split<=frame.length;split++){
            long id=s.open();byte[] padded=new byte[frame.length+7];System.arraycopy(frame,0,padded,3,frame.length);
            byte[] first=s.feed(id,padded,3,split);
            byte[] actual=split==frame.length?first:s.feed(id,padded,3+split,frame.length-split);
            ok(Arrays.equals(q,actual));Arrays.fill(padded,(byte)0);actual[0]++;
            ok(Arrays.equals(TcpDnsFraming.encode(r),s.reply(id,r)));s.close(id);
        }
        for(int[] range:new int[][]{{-1,1},{0,-1},{Integer.MAX_VALUE,1},{1,Integer.MAX_VALUE},{frame.length,1}}){
            long id=s.open();fails(()->s.feed(id,frame,range[0],range[1]));ok(!s.contains(id));
        }
        System.out.println("TCP sessions: "+checks+" assertions OK");
    }
}
