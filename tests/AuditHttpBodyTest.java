package fr.bloquepub.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.security.cert.Certificate;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
public final class AuditHttpBodyTest {
    static int checks;
    static void ok(boolean b){checks++;if(!b)throw new AssertionError("HTTP audit #"+checks);}
    interface Io {void run()throws IOException;}
    static void fails(Class<? extends IOException> type,Io run)throws IOException{
        try{run.run();}catch(IOException e){ok(type.isInstance(e));return;}throw new AssertionError("Expected "+type.getSimpleName());
    }
    static final class FakeHttps extends HttpsURLConnection {
        final String length,encoding;final byte[] data;int opened;
        FakeHttps(String length,String encoding,byte[] data)throws Exception{super(new URL("https://example.net"));this.length=length;this.encoding=encoding;this.data=data;}
        public String getHeaderField(String name){return "Content-Length".equalsIgnoreCase(name)?length:"Content-Encoding".equalsIgnoreCase(name)?encoding:null;}
        public InputStream getInputStream(){opened++;return new ByteArrayInputStream(data);}
        public void disconnect(){} public void connect(){} public boolean usingProxy(){return false;}
        public String getCipherSuite(){return "test";} public Certificate[] getLocalCertificates(){return null;} public Certificate[] getServerCertificates(){return null;}
    }
    public static void main(String[] args)throws Exception{
        AtomicLong clock=new AtomicLong();
        Net.Budget budget=new Net.Budget(10,clock::get);
        ok(budget.timeout(100)==10);ok(budget.timeout(2)==2);
        clock.set(9_000_001);ok(budget.timeout(100)==1);
        clock.set(10_000_000);fails(SocketTimeoutException.class,budget::check);
        clock.set(Long.MAX_VALUE-500_000);Net.Budget wrapped=new Net.Budget(2,clock::get);
        clock.addAndGet(1_000_000);ok(wrapped.timeout(100)==1);
        clock.addAndGet(1_000_000);fails(SocketTimeoutException.class,wrapped::check);
        clock.set(0);Net.Budget fresh=new Net.Budget(100,clock::get);
        byte[] bytes={1,2,3};
        for(int declared:new int[]{-1,3})ok(Arrays.equals(bytes,Net.read(Net.checkedBody(new ByteArrayInputStream(bytes),declared,fresh),3)));
        fails(EOFException.class,()->Net.read(Net.checkedBody(new ByteArrayInputStream(bytes),4,fresh),4));
        fails(IOException.class,()->Net.read(Net.checkedBody(new ByteArrayInputStream(bytes),2,fresh),4));
        fails(IOException.class,()->Net.read(Net.checkedBody(new ByteArrayInputStream(bytes),-1,fresh),2));
        ok(Net.read(Net.checkedBody(new ByteArrayInputStream(new byte[0]),0,fresh),0).length==0);
        // The direct reader must preserve strict framing even when the stream
        // has no wrapper, and must close on success or failure.
        for(int size:new int[]{0,1,3,1024,65535}){
            byte[] expected=new byte[size];Arrays.fill(expected,(byte)42);
            ok(Arrays.equals(expected,Net.readKnownBody(Net.checkedBody(new ByteArrayInputStream(expected),size,fresh),size,65535)));
        }
        fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes),4,4));
        fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes),2,4));
        fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes),-1,4));
        fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes),5,4));
        fails(IOException.class,()->Net.readKnownBody(new InputStream(){
            public int read(){return -1;}
            public int read(byte[] b,int off,int len){return 0;}
        },3,3));
        fails(IOException.class,()->Net.readKnownBody(new InputStream(){
            public int read(){return -1;}
            public int read(byte[] b,int off,int len){return len+1;}
        },3,3));
        boolean[] closed={false};
        fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes){
            public void close(){closed[0]=true;}
        },4,4));ok(closed[0]);
        for(int invalidLength:new int[]{-1,5}){
            closed[0]=false;
            fails(IOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes){
                public void close(){closed[0]=true;}
            },invalidLength,4));ok(closed[0]);
        }
        closed[0]=false;
        try{
            fails(InterruptedIOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes){
                public int read(){Thread.currentThread().interrupt();return -1;}
                public void close(){closed[0]=true;}
            },3,3));ok(closed[0]);
        }finally{Thread.interrupted();}
        Thread.currentThread().interrupt();
        try{fails(InterruptedIOException.class,()->Net.readKnownBody(new ByteArrayInputStream(bytes),3,3));}
        finally{Thread.interrupted();}
        // Guard parity with the old regex/split/trim implementations.
        for(String age:new String[]{null,"","0","00","1","0\n"," 0","\u0000","00000000000000000000000"})
            ok(Net.freshAge(age)==(age==null||age.matches("0+")));
        for(String mime:new String[]{null,"","application/dns-message","Application/DNS-Message"," appLICATION/dns-message ; charset=utf-8","application/dns-messagex","application/dns-message\n",";application/dns-message","\u00a0application/dns-message"})
            ok(Net.dnsMime(mime)==(mime!=null&&mime.split(";",2)[0].trim().equalsIgnoreCase("application/dns-message")));
        byte[] large=new byte[32769];
        ok(Arrays.equals(large,Net.readKnownBody(new ByteArrayInputStream(large){
            public int read(byte[] b,int off,int len){if(len>8192)throw new AssertionError("unbounded read");return super.read(b,off,len);}
        },large.length,large.length)));
        FakeHttps good=new FakeHttps("3","identity",bytes);good.setReadTimeout(7000);
        ok(Arrays.equals(bytes,Net.read(Net.body(good,fresh,3),3)));ok(good.opened==1&&good.getReadTimeout()==100);
        for(String invalid:new String[]{"-1","3, 3","9223372036854775808","","4"}){
            FakeHttps bad=new FakeHttps(invalid,null,bytes);fails(IOException.class,()->Net.body(bad,fresh,3));ok(bad.opened==0);
        }
        FakeHttps compressed=new FakeHttps("3","gzip",bytes);fails(IOException.class,()->Net.body(compressed,fresh,3));ok(compressed.opened==0);
        FakeHttps incomplete=new FakeHttps("4",null,bytes);fails(EOFException.class,()->Net.read(Net.body(incomplete,fresh,4),4));
        FakeHttps chunked=new FakeHttps(null,null,bytes);ok(Arrays.equals(bytes,Net.read(Net.body(chunked,fresh,3),3)));
        InputStream single=Net.checkedBody(new ByteArrayInputStream(bytes),3,fresh);ok(single.read()==1);ok(single.read()==2);ok(single.read()==3);ok(single.read()==-1);single.close();
        InputStream slow=new InputStream(){public int read(){clock.addAndGet(25_000_000);return 1;}public int read(byte[] b,int off,int len){b[off]=1;return read();}};
        fails(SocketTimeoutException.class,()->Net.read(Net.checkedBody(slow,-1,fresh),100));ok(clock.get()==100_000_000);
        clock.set(0);Net.Budget interrupted=new Net.Budget(100,clock::get);
        Thread.currentThread().interrupt();try{fails(InterruptedIOException.class,interrupted::check);}finally{Thread.interrupted();}
        for(int max:new int[]{0,1,7,8191,8192,8193,Integer.MAX_VALUE}){
            int[] read={0};
            InputStream bounded=new InputStream(){public int read(){throw new AssertionError();}public int read(byte[] b,int off,int len){ok(len==Math.min(8192L,(long)max+1));ok(b.length==len);read[0]++;return -1;}};
            Net.copy(bounded,new ByteArrayOutputStream(),max);ok(read[0]==1);
        }
        ByteArrayOutputStream limited=new ByteArrayOutputStream();
        fails(IOException.class,()->Net.copy(new ByteArrayInputStream(new byte[8200]),limited,8193));ok(limited.size()==8192);
        for(int invalidByte:new int[]{-2,256,Integer.MAX_VALUE}){
            InputStream broken=new InputStream(){public int read(){return invalidByte;}};
            fails(IOException.class,()->Net.checkedBody(broken,-1,interrupted).read());
        }
        InputStream overReporting=new InputStream(){public int read(){return -1;}public int read(byte[] b,int off,int len){return len+1;}};
        fails(IOException.class,()->Net.copy(overReporting,new ByteArrayOutputStream(),5));
        File dir=Files.createTempDirectory("audit-http").toFile();
        try(RuleStaging s=new RuleStaging(dir)){
            StringBuilder list=new StringBuilder();for(int i=0;i<1200;i++)list.append("||ad").append(i).append(".example.net^\n");
            byte[] raw=list.toString().getBytes(StandardCharsets.UTF_8);
            s.receive(new ByteArrayInputStream(raw));ok(s.parse().deny.size()==1200);
            fails(EOFException.class,()->s.receive(Net.checkedBody(new ByteArrayInputStream(raw),raw.length+20,interrupted)));
            fails(IOException.class,s::parse);fails(IOException.class,()->s.copyTo(new ByteArrayOutputStream()));
            s.receive(Net.checkedBody(new ByteArrayInputStream(raw),raw.length,interrupted));ok(s.parse().deny.size()==1200);
        }finally{ok(dir.delete());}
        System.out.println("Audit HTTP: "+checks+" assertions OK; monotonic budget, lengths, slow stream, staging");
    }
}
