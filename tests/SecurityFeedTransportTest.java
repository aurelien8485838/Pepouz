package fr.pepouz.app;

import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.Certificate;
import java.util.Arrays;
import javax.net.ssl.HttpsURLConnection;

public final class SecurityFeedTransportTest {
    static int checks;
    interface Attempt { void run() throws Exception; }
    static void ok(boolean b) { if (!b) throw new AssertionError("transport " + checks); checks++; }
    static void reject(Attempt a) throws Exception {
        try { a.run(); throw new AssertionError("accepted invalid transport"); }
        catch (IOException expected) { checks++; }
    }
    static final class Fake extends HttpsURLConnection {
        int status = 200, opens, closes, disconnects;
        String length, encoding, age;
        byte[] body;
        Fake(byte[] body) throws MalformedURLException { super(new URL("https://feed.example/list")); this.body=body; }
        public int getResponseCode(){return status;}
        public String getHeaderField(String name){return "Content-Length".equals(name)?length:"Content-Encoding".equals(name)?encoding:"Age".equals(name)?age:null;}
        public InputStream getInputStream(){opens++;return new ByteArrayInputStream(body){public void close(){closes++;}};}
        public void disconnect(){disconnects++;} public void connect(){} public boolean usingProxy(){return false;}
        public String getCipherSuite(){return "test";} public Certificate[] getLocalCertificates(){return null;} public Certificate[] getServerCertificates(){return null;}
    }
    public static void main(String[] args) throws Exception {
        String url="https://feed.example/list";
        ok(SecurityFeedTransport.authorized(url,url).toExternalForm().equals(url));
        reject(()->SecurityFeedTransport.authorized(url,"https://other.example/list"));
        for(String bad:new String[]{"http://feed.example/list","https://user@feed.example/list","https://feed.example:444/list","https://feed.example/list#x","https://feed.example/list?q=x","https://feed.example/a/../list","https://feed.example"})
            reject(()->SecurityFeedTransport.authorized(bad,bad));
        byte[] body="bad.example\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] hash=MessageDigest.getInstance("SHA-256").digest(body);
        KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA");gen.initialize(2048);KeyPair key=gen.generateKeyPair();
        Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(key.getPrivate());signer.update(SecurityFeedManifest.canonical("synthetic",2,200,body.length,hash));
        SecurityFeedManifest manifest=SecurityFeedManifest.verify("synthetic",key.getPublic(),1,100,"synthetic",2,200,body.length,hash,signer.sign());
        Fake good=new Fake(body);good.length=Integer.toString(body.length);
        ok(Arrays.equals(body,SecurityFeedTransport.receive(good,manifest,new Net.Budget(1000))));
        ok(good.opens==1&&good.closes==1&&good.disconnects==1&&!good.getInstanceFollowRedirects()&&!good.getUseCaches());
        for(String age:new String[]{"0","00"}){
            Fake f=new Fake(body);f.age=age;ok(Arrays.equals(body,SecurityFeedTransport.receive(f,manifest,new Net.Budget(1000))));ok(f.closes==1&&f.disconnects==1);
        }
        for(String age:new String[]{"1","invalid","-1","0, 1",""}){
            Fake f=new Fake(body);f.age=age;reject(()->SecurityFeedTransport.receive(f,manifest,new Net.Budget(1000)));ok(f.opens==0&&f.disconnects==1);
        }
        Fake redirect=new Fake(body);redirect.status=302;
        reject(()->SecurityFeedTransport.receive(redirect,manifest,new Net.Budget(1000)));ok(redirect.opens==0&&redirect.disconnects==1);
        Fake encoded=new Fake(body);encoded.encoding="gzip";
        reject(()->SecurityFeedTransport.receive(encoded,manifest,new Net.Budget(1000)));ok(encoded.opens==0&&encoded.disconnects==1);
        Fake mismatch=new Fake(body);mismatch.length="999";
        reject(()->SecurityFeedTransport.receive(mismatch,manifest,new Net.Budget(1000)));ok(mismatch.opens==0&&mismatch.disconnects==1);
        for(byte[] invalid:new byte[][]{Arrays.copyOf(body,body.length-1),Arrays.copyOf(body,body.length+1),new byte[body.length]}){
            Fake f=new Fake(invalid);reject(()->SecurityFeedTransport.receive(f,manifest,new Net.Budget(1000)));ok(f.closes==1&&f.disconnects==1);
        }
        Fake noLength=new Fake(body);ok(Arrays.equals(body,SecurityFeedTransport.receive(noLength,manifest,new Net.Budget(1000))));
        Fake expired=new Fake(body);java.util.concurrent.atomic.AtomicLong clock=new java.util.concurrent.atomic.AtomicLong();Net.Budget budget=new Net.Budget(1,clock::get);clock.set(1_000_000);
        reject(()->SecurityFeedTransport.receive(expired,manifest,budget));ok(expired.opens==0&&expired.disconnects==1);
        Fake interrupted=new Fake(body);Thread.currentThread().interrupt();try{reject(()->SecurityFeedTransport.receive(interrupted,manifest,new Net.Budget(1000)));}finally{Thread.interrupted();}ok(interrupted.disconnects==1);
        for (SecurityFeedManifest.Family family : SecurityFeedManifest.Family.values()) {
            byte[] wire=SecurityManifestWire.encode(family,"synthetic",2,200,body.length,hash,new byte[256]);
            Fake manifestOk=new Fake(wire);manifestOk.length=Integer.toString(wire.length);
            ok(Arrays.equals(wire,SecurityFeedTransport.receiveManifest(family,manifestOk,new Net.Budget(1000))));
            ok(manifestOk.closes==1&&manifestOk.disconnects==1&&!manifestOk.getInstanceFollowRedirects()&&!manifestOk.getUseCaches());
            Fake chunked=new Fake(wire);ok(Arrays.equals(wire,SecurityFeedTransport.receiveManifest(family,chunked,new Net.Budget(1000))));
            for(String age:new String[]{"1","invalid","-1"}){
                Fake f=new Fake(wire);f.age=age;reject(()->SecurityFeedTransport.receiveManifest(family,f,new Net.Budget(1000)));ok(f.opens==0&&f.disconnects==1);
            }
            Fake old=new Fake(wire);old.status=302;reject(()->SecurityFeedTransport.receiveManifest(family,old,new Net.Budget(1000)));ok(old.opens==0&&old.disconnects==1);
            Fake compressed=new Fake(wire);compressed.encoding="gzip";reject(()->SecurityFeedTransport.receiveManifest(family,compressed,new Net.Budget(1000)));ok(compressed.opens==0&&compressed.disconnects==1);
            Fake large=new Fake(wire);large.length="2049";reject(()->SecurityFeedTransport.receiveManifest(family,large,new Net.Budget(1000)));ok(large.opens==0&&large.disconnects==1);
            for(byte[] invalid:new byte[][]{new byte[0],new byte[2049],Arrays.copyOf(wire,wire.length-1)}){
                Fake f=new Fake(invalid);reject(()->SecurityFeedTransport.receiveManifest(family,f,new Net.Budget(1000)));ok(f.closes==1&&f.disconnects==1);
            }
            Fake truncated=new Fake(wire);truncated.length=Integer.toString(wire.length+1);reject(()->SecurityFeedTransport.receiveManifest(family,truncated,new Net.Budget(1000)));ok(truncated.closes==1&&truncated.disconnects==1);
            Fake cancelled=new Fake(wire);Thread.currentThread().interrupt();try{reject(()->SecurityFeedTransport.receiveManifest(family,cancelled,new Net.Budget(1000)));}finally{Thread.interrupted();}ok(cancelled.opens==0&&cancelled.disconnects==1);
            SecurityFeedManifest.Family other=family==SecurityFeedManifest.Family.SECURITY?SecurityFeedManifest.Family.ADVERTISING:SecurityFeedManifest.Family.SECURITY;
            Fake cross=new Fake(wire);reject(()->SecurityFeedTransport.receiveManifest(other,cross,new Net.Budget(1000)));
            ok(cross.closes==1&&cross.disconnects==1);
        }
        Fake noFamily=new Fake(new byte[]{1});
        reject(()->SecurityFeedTransport.receiveManifest(null,noFamily,new Net.Budget(1000)));
        ok(noFamily.opens==0&&noFamily.disconnects==1);
        // Actual TLS sockets, isolated trust store, no changes to global TLS defaults.
        java.nio.file.Path dir=java.nio.file.Files.createTempDirectory("pepouz-tls");
        java.nio.file.Path store=dir.resolve("server.p12");
        char[] password="test-only-password".toCharArray();
        try {
            Process keytool=new ProcessBuilder(System.getProperty("java.home")+"/bin/keytool",
                    "-genkeypair","-alias","localhost","-keyalg","RSA","-keysize","2048",
                    "-dname","CN=localhost","-ext","SAN=dns:localhost","-validity","2",
                    "-storetype","PKCS12","-keystore",store.toString(),
                    "-storepass",new String(password),"-keypass",new String(password)).redirectErrorStream(true).start();
            byte[] output=keytool.getInputStream().readAllBytes();
            if(keytool.waitFor()!=0)throw new IOException(new String(output));
            KeyStore ks=KeyStore.getInstance("PKCS12");
            try(InputStream in=java.nio.file.Files.newInputStream(store)){ks.load(in,password);}
            javax.net.ssl.KeyManagerFactory km=javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
            km.init(ks,password);
            javax.net.ssl.SSLContext serverContext=javax.net.ssl.SSLContext.getInstance("TLS");
            serverContext.init(km.getKeyManagers(),null,null);
            KeyStore trust=KeyStore.getInstance("PKCS12");trust.load(null,null);
            trust.setCertificateEntry("localhost",ks.getCertificate("localhost"));
            javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            tm.init(trust);
            javax.net.ssl.SSLContext client=javax.net.ssl.SSLContext.getInstance("TLS");client.init(null,tm.getTrustManagers(),null);
            com.sun.net.httpserver.HttpsServer server=com.sun.net.httpserver.HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0),0);
            server.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(serverContext));
            java.util.concurrent.atomic.AtomicReference<byte[]> envelope=new java.util.concurrent.atomic.AtomicReference<>();
            server.createContext("/manifest",exchange->{
                byte[] bytes=envelope.get();exchange.sendResponseHeaders(200,bytes.length);
                try(OutputStream out=exchange.getResponseBody()){out.write(bytes);}finally{exchange.close();}
            });
            server.createContext("/body",exchange->{
                exchange.sendResponseHeaders(200,body.length);
                try(OutputStream out=exchange.getResponseBody()){out.write(body);}finally{exchange.close();}
            });
            server.start();
            try {
                String base="https://localhost:"+server.getAddress().getPort();
                for(SecurityFeedManifest.Family family:SecurityFeedManifest.Family.values()){
                    long now=System.currentTimeMillis(), expires=now+3600000;
                    signer.initSign(key.getPrivate());
                    signer.update(SecurityFeedManifest.canonical(family,"synthetic",2,expires,body.length,hash));
                    byte[] signed=signer.sign();
                    envelope.set(SecurityManifestWire.encode(family,"synthetic",2,expires,body.length,hash,signed));
                    HttpsURLConnection c=(HttpsURLConnection)new URL(base+"/manifest").openConnection();
                    c.setSSLSocketFactory(client.getSocketFactory());
                    byte[] received=SecurityFeedTransport.receiveManifest(family,c,new Net.Budget(5000));
                    SecurityManifestWire.Declaration d=SecurityManifestWire.decode(family,received);
                    SecurityFeedManifest.requireFresh(d.expires,now);
                    SecurityFeedManifest verified=SecurityFeedManifest.verify(family,"synthetic",key.getPublic(),1,now,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());
                    HttpsURLConnection data=(HttpsURLConnection)new URL(base+"/body").openConnection();
                    data.setSSLSocketFactory(client.getSocketFactory());
                    ok(Arrays.equals(body,SecurityFeedTransport.receive(data,verified,new Net.Budget(5000))));
                    reject(()->SecurityFeedManifest.verify(family,"synthetic",key.getPublic(),2,now,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature()));
                    signed[0]^=1;
                    envelope.set(SecurityManifestWire.encode(family,"synthetic",3,expires,body.length,hash,signed));
                    HttpsURLConnection bad=(HttpsURLConnection)new URL(base+"/manifest").openConnection();
                    bad.setSSLSocketFactory(client.getSocketFactory());
                    SecurityManifestWire.Declaration invalid=SecurityManifestWire.decode(family,SecurityFeedTransport.receiveManifest(family,bad,new Net.Budget(5000)));
                    reject(()->SecurityFeedManifest.verify(family,"synthetic",key.getPublic(),2,now,invalid.source,invalid.sequence,invalid.expires,invalid.length,invalid.digest(),invalid.signature()));
                }
                HttpsURLConnection untrusted=(HttpsURLConnection)new URL(base+"/manifest").openConnection();
                reject(()->SecurityFeedTransport.receiveManifest(SecurityFeedManifest.Family.ADVERTISING,untrusted,new Net.Budget(5000)));
                System.out.println("REAL_TLS_SIGNED_BOTH_FAMILIES_PASS");
            } finally {server.stop(0);}
        } finally {java.nio.file.Files.deleteIfExists(store);java.nio.file.Files.deleteIfExists(dir);}
        System.out.println("SecurityFeedTransport: "+checks+" assertions OK");
    }
}
