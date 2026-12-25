package fr.pepouz.app;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Runs as the independent test APK UID, never as instrumentation of the VPN app. */
public final class VpnProbeActivity extends Activity {
    private static final String TAG="PepouzVpnProbe";
    @Override public void onCreate(Bundle b){
        super.onCreate(b);
        TextView view=new TextView(this);view.setText("VPN probe running");setContentView(view);
        final String action=getIntent().getAction();
        final boolean h4="h4-standard".equals(action)||"h4-protected".equals(action);
        final String nonce=getIntent().getStringExtra("h4_nonce");
        if(h4&&(nonce==null||!nonce.matches("[0-9a-f]{32}"))){finish();return;}
        final boolean protectedMode=!"standard".equals(action)&&!"h4-standard".equals(action);
        final boolean renewed="renewed".equals(getIntent().getAction());
        final boolean live="live-ads".equals(getIntent().getAction());
        new Thread(()->{
            try{
                if(android.os.Process.myUid()==getPackageManager().getApplicationInfo("fr.pepouz.app.experimental",0).uid)
                    throw new IOException("probe shares VPN owner UID");
                for(String server:new String[]{"10.231.0.2","fd42:4250::2"})
                    for(boolean tcp:new boolean[]{false,true})
                        for(String name:(h4?new String[]{"example.com","malware.testcategory.com"}:live?new String[]{"example.com","malware.testcategory.com","googleads.g.doubleclick.net","securepubads.g.doubleclick.net","pagead2.googlesyndication.com","ad.doubleclick.net"}:renewed||"before-renew".equals(getIntent().getAction())?new String[]{"example.com","malware.testcategory.com","googleads.g.doubleclick.net","pepouz-recipe-ads.invalid","example.net"}:new String[]{"example.com","malware.testcategory.com","googleads.g.doubleclick.net","pepouz-recipe-ads.invalid"})){
                            byte[] q=query(name);
                            long start=android.os.SystemClock.elapsedRealtimeNanos();
                            byte[] r=exchange(server,tcp,q);
                            long elapsed=android.os.SystemClock.elapsedRealtimeNanos()-start;
                            boolean localAds=(live&&!name.equals("example.com")&&!name.equals("malware.testcategory.com"))||name.equals("googleads.g.doubleclick.net")||name.equals("pepouz-recipe-ads.invalid")||(renewed&&name.equals("example.net"));
                            if(localAds)verifyLocalBlock(q,r);
                            else verify(q,r,protectedMode&&name.startsWith("malware."));
                            if(h4)Log.i(TAG,"H4 "+nonce+" "+action+" PASS "+server+" "+(tcp?"TCP":"UDP")+" "+name+" "+(elapsed/1000));
                            Log.i(TAG,"PASS "+server+" "+(tcp?"TCP":"UDP")+" "+name);
                            Log.i(TAG,"LATENCY_US "+server+" "+(tcp?"TCP":"UDP")+" "+name+" "+(elapsed/1000));
                        }
                if(h4)Log.i(TAG,"H4 "+nonce+" "+action+" COMPLETE");
                Log.i(TAG,"PEPOUZ_VPN_PACKETS_PASS");
                runOnUiThread(this::finish);
            }catch(Exception e){if(h4)Log.i(TAG,"H4 "+nonce+" "+action+" FAIL");Log.e(TAG,"PEPOUZ_VPN_PACKETS_FAIL",e);}
        },"vpn-probe").start();
    }
    private static byte[] query(String name)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        for(int n:new int[]{0x5271,0x100,1,0,0,0})out.writeShort(n);
        for(String label:name.split("\\.")){byte[] b=label.getBytes(StandardCharsets.US_ASCII);out.writeByte(b.length);out.write(b);}
        out.writeByte(0);out.writeShort(1);out.writeShort(1);return bytes.toByteArray();
    }
    private static byte[] exchange(String server,boolean tcp,byte[] q)throws IOException{
        InetAddress address=InetAddress.getByName(server);
        if(tcp){try(Socket socket=new Socket()){
            socket.connect(new InetSocketAddress(address,53),8000);socket.setSoTimeout(12000);
            DataOutputStream out=new DataOutputStream(socket.getOutputStream());out.writeShort(q.length);out.write(q);out.flush();
            DataInputStream in=new DataInputStream(socket.getInputStream());byte[] r=new byte[in.readUnsignedShort()];in.readFully(r);return r;
        }}
        try(DatagramSocket socket=new DatagramSocket()){
            socket.connect(address,53);socket.setSoTimeout(12000);
            socket.send(new DatagramPacket(q,q.length));byte[] buf=new byte[65535];DatagramPacket reply=new DatagramPacket(buf,buf.length);socket.receive(reply);
            return Arrays.copyOf(buf,reply.getLength());
        }
    }
    private static int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
    private static int skipName(byte[] b,int p)throws IOException{
        while(p<b.length){int n=b[p++]&255;if(n==0)return p;if((n&192)==192&&p<b.length)return p+1;if(n>63||p+n>b.length)break;p+=n;}throw new IOException("invalid RR name");
    }
    // Local DnsPolicy denial is NXDOMAIN, unlike Cloudflare's zero-address answer.
    private static void verifyLocalBlock(byte[] q,byte[] r)throws IOException{
        int p=q.length;
        // Since 0.9.3 the refusal carries one SOA record (RFC 2308), so that the phone may remember it for ten seconds. Never an address.
        if(r.length!=p+34||u16(r,0)!=0x5271||(u16(r,2)&0x800f)!=0x8003
                ||u16(r,4)!=1||u16(r,6)!=0||u16(r,8)!=1||u16(r,10)!=0
                ||!Arrays.equals(Arrays.copyOfRange(q,12,p),Arrays.copyOfRange(r,12,p))
                ||u16(r,p)!=0xc00c||u16(r,p+2)!=6||u16(r,p+4)!=1||u16(r,p+6)!=0||u16(r,p+8)!=10||u16(r,p+10)!=22)
            throw new IOException("expected local NXDOMAIN with its SOA record only");
    }
    private static void verify(byte[] q,byte[] r,boolean blocked)throws IOException{
        if(r.length<q.length||u16(r,0)!=0x5271||(u16(r,2)&0x800f)!=0x8000||u16(r,4)!=1||!Arrays.equals(Arrays.copyOfRange(q,12,q.length),Arrays.copyOfRange(r,12,q.length)))throw new IOException("invalid DNS response");
        int p=q.length,count=0,zeros=0;
        for(int i=0;i<u16(r,6);i++){
            p=skipName(r,p);if(p+10>r.length)throw new IOException("short RR");
            int type=u16(r,p),cls=u16(r,p+2),len=u16(r,p+8);p+=10;
            if(p+len>r.length)throw new IOException("short RDATA");
            if(type==1&&cls==1){if(len!=4)throw new IOException("invalid A");count++;if(r[p]==0&&r[p+1]==0&&r[p+2]==0&&r[p+3]==0)zeros++;}
            p+=len;
        }
        if(blocked?(count!=1||zeros!=1):(count==0||zeros!=0))throw new IOException("unexpected DNS policy");
    }
}
