package fr.pepouz.app;
import java.io.*;
import java.net.*;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

/** The real HTTPS client of the application, answered by a scripted connection: no network, no phone needed. */
public final class HttpClientTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("HTTP #"+(checks+1));checks++;}
    /** One scripted answer per opened connection. */
    static final class Answer {
        int code=200;byte[] body=new byte[0];Map<String,String> headers=new HashMap<>();IOException failure;
        Answer(int code,byte[] body,String... h){this.code=code;this.body=body;for(int i=0;i<h.length;i+=2)headers.put(h[i].toLowerCase(Locale.ROOT),h[i+1]);}
    }
    static final Deque<Answer> script=new ArrayDeque<>();
    static final List<Fake> opened=new ArrayList<>();
    static final class Fake extends HttpsURLConnection {
        final Answer a;final ByteArrayOutputStream sent=new ByteArrayOutputStream();boolean closed;final Map<String,String> asked=new HashMap<>();int fixed=-1;
        Fake(URL u,Answer a){super(u);this.a=a;}
        @Override public String getCipherSuite(){return "x";}
        @Override public java.security.cert.Certificate[] getLocalCertificates(){return null;}
        @Override public java.security.cert.Certificate[] getServerCertificates(){return null;}
        @Override public void disconnect(){closed=true;}
        @Override public boolean usingProxy(){return false;}
        @Override public void connect(){}
        @Override public OutputStream getOutputStream(){return sent;}
        @Override public void setFixedLengthStreamingMode(int n){fixed=n;}
        @Override public void setRequestProperty(String k,String v){asked.put(k,v);}
        @Override public int getResponseCode()throws IOException{if(a.failure!=null)throw a.failure;return a.code;}
        @Override public InputStream getInputStream(){return new ByteArrayInputStream(a.body);}
        @Override public String getHeaderField(String n){return a.headers.get(n.toLowerCase(Locale.ROOT));}
        @Override public String getContentType(){return getHeaderField("Content-Type");}
        @Override public long getContentLengthLong(){String l=getHeaderField("Content-Length");return l==null?-1:Long.parseLong(l);}
    }
    interface Call {void run()throws IOException;}
    static IOException fails(Call c){try{c.run();}catch(IOException e){checks++;return e;}throw new AssertionError("accepted #"+(checks+1));}
    static Fake last(){return opened.get(opened.size()-1);}
    static byte[] ask(byte[] q,Answer a)throws IOException{script.clear();script.add(a);return Net.exchangeDns(URL_DNS,q,new Net.Budget(8000));}
    static final String URL_DNS="https://security.cloudflare-dns.com/dns-query",MIME="application/dns-message",API="https://api.github.com/x";

    public static void main(String[] args)throws Exception{
        URL.setURLStreamHandlerFactory(p->!"https".equals(p)?null:new URLStreamHandler(){
            @Override protected URLConnection openConnection(URL u){Fake f=new Fake(u,script.remove());opened.add(f);return f;}
            @Override protected int getDefaultPort(){return 443;}});
        byte[] q=NetworkTest.query(),r=NetworkTest.answer(q,60);String n=String.valueOf(r.length);

        // An ordinary exchange, with and without an announced length.
        ok(Arrays.equals(ask(q,new Answer(200,r,"Content-Type",MIME,"Content-Length",n)),r));
        Fake f=last();ok(f.closed&&Arrays.equals(f.sent.toByteArray(),q)&&f.fixed==q.length&&"POST".equals(f.getRequestMethod())&&!f.getInstanceFollowRedirects());
        ok(MIME.equals(f.asked.get("Content-Type"))&&MIME.equals(f.asked.get("Accept"))&&"identity".equals(f.asked.get("Accept-Encoding"))&&f.asked.get("Cookie")==null);
        ok(f.getConnectTimeout()>0&&f.getConnectTimeout()<=3000&&f.getReadTimeout()>0&&f.getReadTimeout()<=4000);
        ok(Arrays.equals(ask(q,new Answer(200,r,"Content-Type",MIME+"; charset=x")),r));
        ok(Arrays.equals(ask(q,new Answer(200,r,"Content-Type",MIME,"Age","0")),r));

        // Everything else is refused, and the connection is always released.
        for(int code:new int[]{201,204,301,302,400,403,404,429,500,503}){
            IOException e=fails(()->ask(q,new Answer(code,r,"Content-Type",MIME,"Content-Length",n,"Location","https://github.com/x")));
            ok(e instanceof Net.HttpStatusException&&((Net.HttpStatusException)e).status==code&&last().closed);
        }
        for(String type:new String[]{"text/html","application/dns-json","application/dns-messages",""}){fails(()->ask(q,new Answer(200,r,"Content-Type",type,"Content-Length",n)));ok(last().closed);}
        fails(()->ask(q,new Answer(200,r,"Content-Length",n)));
        for(String age:new String[]{"1","300","-1","","x"})fails(()->ask(q,new Answer(200,r,"Content-Type",MIME,"Content-Length",n,"Age",age)));
        fails(()->ask(q,new Answer(200,r,"Content-Type",MIME,"Content-Length",n,"Content-Encoding","gzip")));
        fails(()->ask(q,new Answer(200,r,"Content-Type",MIME,"Content-Length",String.valueOf(r.length+1))));
        fails(()->ask(q,new Answer(200,r,"Content-Type",MIME,"Content-Length",String.valueOf(r.length-1))));
        byte[] most=new byte[65535],more=new byte[65536];
        ok(ask(q,new Answer(200,most,"Content-Type",MIME,"Content-Length","65535")).length==65535);
        ok(ask(q,new Answer(200,most,"Content-Type",MIME)).length==65535);
        fails(()->ask(q,new Answer(200,more,"Content-Type",MIME,"Content-Length","65536")));
        fails(()->ask(q,new Answer(200,more,"Content-Type",MIME)));
        Answer dead=new Answer(200,r);dead.failure=new SocketTimeoutException();ok(fails(()->ask(q,dead)) instanceof SocketTimeoutException&&last().closed);

        // Only plain HTTPS addresses are ever opened.
        int before=opened.size();
        for(String u:new String[]{"http://github.com/x","https://github.com:8443/x","https://a@github.com/x","https://github.com/x#y","ftp://github.com/x"})fails(()->Net.open(u));
        ok(opened.size()==before);

        // Updates: a redirection is followed only when asked for, only to GitHub, and never for ever.
        script.clear();script.add(new Answer(200,r));ok(Net.get(API,false,new Net.Budget(15000))==last()&&!last().closed);
        for(int code:new int[]{299,304,400,404,500}){script.clear();script.add(new Answer(code,r));IOException e=fails(()->Net.get(API,true,new Net.Budget(15000)));ok(((Net.HttpStatusException)e).status==code&&last().closed);}
        String next="https://release-assets.githubusercontent.com/file";
        for(int code:new int[]{300,302,399}){script.clear();script.add(new Answer(code,r,"Location",next));script.add(new Answer(200,r));ok(Net.get(API,true,new Net.Budget(15000)).getURL().toString().equals(next));ok(opened.get(opened.size()-2).closed);}
        script.clear();script.add(new Answer(302,r,"Location",next));before=opened.size();fails(()->Net.get(API,false,new Net.Budget(15000)));ok(opened.size()==before+1);
        for(String away:new String[]{"https://evil.example/file","http://github.com/x","https://github.com.evil.example/x","https://github.com:444/x"}){
            script.clear();script.add(new Answer(302,r,"Location",away));before=opened.size();fails(()->Net.get(API,true,new Net.Budget(15000)));ok(opened.size()==before+1&&last().closed);}
        script.clear();for(int i=0;i<9;i++)script.add(new Answer(302,r,"Location",next));before=opened.size();fails(()->Net.get(API,true,new Net.Budget(15000)));ok(opened.size()==before+5);
        script.clear();script.add(new Answer(400,r,"Location",next));ok(((Net.HttpStatusException)fails(()->Net.get(API,true,new Net.Budget(15000)))).status==400);
        System.out.println("PASS https client: "+checks);
    }
}
