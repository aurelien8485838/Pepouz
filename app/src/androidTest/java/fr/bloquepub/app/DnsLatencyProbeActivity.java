package fr.bloquepub.app;

import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Log;
import android.widget.TextView;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.net.ssl.HttpsURLConnection;

/** Independent test UID. Fixed benign DNS only; never modifies VPN or production state. */
public final class DnsLatencyProbeActivity extends Activity {
    private static final String TAG = "PepouzLatencyProbe";
    static final String ACTION = "pepouz-latency-v1";
    static final String ENDPOINT = "https://security.cloudflare-dns.com/dns-query";
    static final String[] NAMES = {"example.com", "example.net"};
    static final String[] SERVERS = {"10.231.0.2", "fd42:4250::2"};
    private static final int TIMEOUT = 8000, MAX = 4096;

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        String nonce = getIntent().getStringExtra("latency_nonce");
        if (!ACTION.equals(getIntent().getAction()) || nonce == null || !nonce.matches("[0-9a-f]{32}")) {
            finish(); return;
        }
        TextView view = new TextView(this);
        view.setText("Recette Pépouz’ — mesures DNS fixes. Ne pas changer de réseau.");
        setContentView(view);
        new Thread(() -> {
            try {
                if (android.os.Process.myUid() == getPackageManager().getApplicationInfo("fr.bloquepub.app", 0).uid)
                    throw new IOException("probe shares owner UID");
                // Warm-up once per name/type; no claim that either cache is controlled.
                for (String name : NAMES) for (int type : new int[]{1,28}) {
                    byte[] q = query(name,type,0x5100+type);
                    measure(q, SERVERS[0], false, false);
                    measure(q, SERVERS[0], false, true);
                }
                int index=0;
                for (int round=0; round<2; round++) for (String server : SERVERS)
                    for (boolean tcp : new boolean[]{false,true}) for (String name : NAMES)
                        for (int type : new int[]{1,28}) {
                            byte[] q=query(name,type,0x5200+index);
                            // Balanced order across rounds and cases.
                            boolean directFirst=((index+round)&1)==0;
                            long tun,direct;
                            if(directFirst) { direct=measure(q,server,tcp,true); tun=measure(q,server,tcp,false); }
                            else { tun=measure(q,server,tcp,false); direct=measure(q,server,tcp,true); }
                            Log.i(TAG,"LAT "+nonce+" "+index+" "+round+" "+server+" "+(tcp?"TCP":"UDP")+" "+name+" "+type+" "+(directFirst?"DT":"TD")+" "+tun+" "+direct);
                            index++;
                        }
                Log.i(TAG,"LAT "+nonce+" COMPLETE");
            } catch (Exception e) {
                Log.i(TAG,"LAT "+nonce+" FAIL");
            } finally { runOnUiThread(this::finish); }
        },"fixed-latency-probe").start();
    }

    static byte[] query(String name,int type,int id) throws IOException {
        if(!Arrays.asList(NAMES).contains(name)||(type!=1&&type!=28)) throw new IOException("fixed case only");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        for(int n:new int[]{id,0x0100,1,0,0,0})out.writeShort(n);
        for(String label:name.split("\\.")){byte[] l=label.getBytes(StandardCharsets.US_ASCII);out.writeByte(l.length);out.write(l);}
        out.writeByte(0);out.writeShort(type);out.writeShort(1);return bytes.toByteArray();
    }
    static long measure(byte[] q,String server,boolean tcp,boolean direct)throws IOException {
        long start=SystemClock.elapsedRealtimeNanos();
        byte[] response=direct?https(q):tun(server,tcp,q);
        long elapsed=SystemClock.elapsedRealtimeNanos()-start;
        verify(q,response);
        return elapsed/1000;
    }
    private static byte[] tun(String server,boolean tcp,byte[] q)throws IOException {
        InetAddress address=InetAddress.getByName(server);
        if(tcp) {
            try(Socket socket=new Socket()) {
                socket.connect(new InetSocketAddress(address,53),TIMEOUT);socket.setSoTimeout(TIMEOUT);
                DataOutputStream out=new DataOutputStream(socket.getOutputStream());out.writeShort(q.length);out.write(q);out.flush();
                DataInputStream in=new DataInputStream(socket.getInputStream());int n=in.readUnsignedShort();
                if(n<12||n>MAX)throw new IOException("response size");
                byte[] r=new byte[n];in.readFully(r);return r;
            }
        }
        try(DatagramSocket socket=new DatagramSocket()){
            socket.connect(address,53);socket.setSoTimeout(TIMEOUT);
            socket.send(new DatagramPacket(q,q.length));byte[] buf=new byte[MAX+1];
            DatagramPacket reply=new DatagramPacket(buf,buf.length);socket.receive(reply);
            if(reply.getLength()>MAX)throw new IOException("response size");
            return Arrays.copyOf(buf,reply.getLength());
        }
    }
    private static byte[] https(byte[] q)throws IOException {
        HttpsURLConnection c=(HttpsURLConnection)new URL(ENDPOINT).openConnection(Proxy.NO_PROXY);
        try {
            c.setInstanceFollowRedirects(false);c.setConnectTimeout(TIMEOUT);c.setReadTimeout(TIMEOUT);
            c.setUseCaches(false);c.setRequestMethod("POST");c.setDoOutput(true);
            c.setRequestProperty("Content-Type","application/dns-message");c.setRequestProperty("Accept","application/dns-message");
            c.setRequestProperty("Cache-Control","no-cache, no-store");c.setRequestProperty("Accept-Encoding","identity");
            c.setFixedLengthStreamingMode(q.length);
            try(OutputStream o=c.getOutputStream()){o.write(q);}
            if(c.getResponseCode()!=200||!"application/dns-message".equalsIgnoreCase(c.getContentType()))throw new IOException("unexpected HTTPS response");
            try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[512];int n;
                while((n=in.read(buffer))!=-1){if(out.size()+n>MAX)throw new IOException("response size");out.write(buffer,0,n);}
                return out.toByteArray();
            }
        } finally {c.disconnect();}
    }
    private static int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
    private static int skipName(byte[] b,int p)throws IOException{
        int labels=0;
        while(p<b.length&&labels++<128){int n=b[p++]&255;if(n==0)return p;
            if((n&192)==192&&p<b.length){int target=((n&63)<<8)|(b[p]&255);if(target>=p-1)throw new IOException("bad pointer");return p+1;}
            if(n>63||p+n>b.length)break;p+=n;
        }throw new IOException("invalid RR name");
    }
    static void verify(byte[] q,byte[] r)throws IOException{
        if(r.length<q.length||r.length>MAX||u16(r,0)!=u16(q,0)||(u16(r,2)&0xFA0F)!=0x8000
                ||u16(r,4)!=1||!Arrays.equals(Arrays.copyOfRange(q,12,q.length),Arrays.copyOfRange(r,12,q.length)))
            throw new IOException("invalid DNS response");
        int expected=u16(q,q.length-4), count=0,p=q.length;
        for(int i=0;i<u16(r,6);i++){
            p=skipName(r,p);if(p+10>r.length)throw new IOException("short record");
            int type=u16(r,p),cls=u16(r,p+2),len=u16(r,p+8);p+=10;
            if(p+len>r.length)throw new IOException("short data");
            if(type==expected&&cls==1){
                if(len!=(expected==1?4:16))throw new IOException("record length");
                boolean nonzero=false;for(int j=0;j<len;j++)nonzero|=r[p+j]!=0;
                if(!nonzero)throw new IOException("blocked answer");count++;
            }p+=len;
        }
        if(count==0)throw new IOException("missing address");
    }
}
