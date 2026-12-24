package fr.pepouz.app;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.HttpsURLConnection;
public final class CrashReportTransportTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("report transport " + checks);checks++;}
    interface Op {void run()throws Exception;}
    static void reject(Op op)throws Exception{try{op.run();throw new AssertionError("accepted");}catch(IOException expected){checks++;}}
    static byte[] body(String v,int j,int n){return ("{\"schema\":1,\"versionCode\":"+v+",\"java\":"+j+",\"native\":"+n+"}").getBytes(StandardCharsets.US_ASCII);}
    static final class Fake extends HttpsURLConnection {
        int status=204, opens, closes, disconnects, length; boolean fail;
        final ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        Fake()throws Exception{super(new URL("https://report.example/submit"));}
        public void setFixedLengthStreamingMode(int n){length=n;super.setFixedLengthStreamingMode(n);}
        public OutputStream getOutputStream() throws IOException{opens++;if(fail)throw new IOException();return new FilterOutputStream(bytes){public void close()throws IOException{closes++;super.close();}};}
        public int getResponseCode(){return status;}
        public InputStream getInputStream(){throw new AssertionError("response body read");}
        public InputStream getErrorStream(){throw new AssertionError("error body read");}
        public void disconnect(){disconnects++;} public void connect(){} public boolean usingProxy(){return false;}
        public String getCipherSuite(){return "test";} public Certificate[] getLocalCertificates(){return null;} public Certificate[] getServerCertificates(){return null;}
    }
    public static void main(String[] args)throws Exception{
        new CrashReportTransport("https://report.example/submit");checks++;
        for(String bad:new String[]{null,"","http://report.example/submit","https://user@report.example/submit","https://report.example:444/submit","https://report.example/submit#x","https://report.example/submit?x=1","https://report.example/a/../submit","https://report.example"})reject(()->new CrashReportTransport(bad));
        byte[] valid=body("35",2,1);ok(CrashReportTransport.valid(valid));ok(CrashReportTransport.valid(body("2147483647",255,255)));
        for(byte[] b:new byte[][]{null,new byte[81],body("0",1,0),body("2147483648",1,0),body("035",1,0),body("35",256,0),body("35",0,256),body("35",0,0),body("35",-1,1),"{}".getBytes(),(new String(valid,StandardCharsets.US_ASCII)+"\n").getBytes(),new String(valid,StandardCharsets.US_ASCII).replace("\"java\":2","\"url\":2").getBytes()}){
            ok(!CrashReportTransport.valid(b));Fake f=new Fake();reject(()->CrashReportTransport.post(f,b,new Net.Budget(1000)));ok(f.opens==0&&f.disconnects==1);
        }
        Fake f=new Fake();CrashReportTransport.post(f,valid,new Net.Budget(1000));ok(java.util.Arrays.equals(f.bytes.toByteArray(),valid));ok(f.length==valid.length&&f.opens==1&&f.closes==1&&f.disconnects==1);ok(!f.getInstanceFollowRedirects()&&!f.getUseCaches()&&f.getDoOutput());ok(f.getRequestMethod().equals("POST")&&f.getRequestProperty("Content-Type").equals("application/json"));
        for(int code:new int[]{200,201,301,302,307,308,400,429,500}){Fake g=new Fake();g.status=code;reject(()->CrashReportTransport.post(g,valid,new Net.Budget(1000)));ok(g.opens==1&&g.disconnects==1);}
        Fake broken=new Fake();broken.fail=true;reject(()->CrashReportTransport.post(broken,valid,new Net.Budget(1000)));ok(broken.disconnects==1);
        AtomicLong clock=new AtomicLong();Net.Budget budget=new Net.Budget(1,clock::get);clock.set(1000000);Fake expired=new Fake();reject(()->CrashReportTransport.post(expired,valid,budget));ok(expired.opens==0&&expired.disconnects==1);
        Fake cancelled=new Fake();Thread.currentThread().interrupt();try{reject(()->CrashReportTransport.post(cancelled,valid,new Net.Budget(1000)));}finally{Thread.interrupted();}ok(cancelled.opens==0&&cancelled.disconnects==1);
        Fake before=new Fake(); reject(()->CrashReportTransport.post(before,valid,new Net.Budget(1000),()->true));
        ok(before.opens==0&&before.disconnects==1);
        Fake afterOpen=new Fake(); reject(()->CrashReportTransport.post(afterOpen,valid,new Net.Budget(1000),()->afterOpen.opens>0));
        ok(afterOpen.opens==1&&afterOpen.bytes.size()==0&&afterOpen.disconnects==1);
        Fake afterWrite=new Fake(); reject(()->CrashReportTransport.post(afterWrite,valid,new Net.Budget(1000),()->afterWrite.bytes.size()>0));
        ok(afterWrite.bytes.size()==valid.length&&afterWrite.disconnects==1);
        System.out.println("Crash report transport: "+checks+" assertions OK");
    }
}
