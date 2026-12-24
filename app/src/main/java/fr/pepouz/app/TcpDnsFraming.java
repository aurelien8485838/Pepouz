package fr.pepouz.app;

import java.io.IOException;
import java.util.Objects;

/** Incremental RFC 1035 TCP framing; one bounded buffer per connection.
 * Transport independent; used by the production TCP VPN adapter. */
public final class TcpDnsFraming {
    public interface Receiver { void accept(byte[] message) throws IOException; }
    private final int maximum;
    private int prefixBytes, length, used;
    private byte[] message;
    private boolean failed;
    public TcpDnsFraming(int maximum) {
        if(maximum<12||maximum>65535)throw new IllegalArgumentException("DNS limit");
        this.maximum=maximum;
    }
    public void feed(byte[] data,int offset,int count,Receiver receiver)throws IOException {
        Objects.requireNonNull(data);Objects.requireNonNull(receiver);
        if(offset<0||count<0||offset>data.length-count)throw new IndexOutOfBoundsException();
        if(failed)throw new IOException("Session invalidated");
        try {
            int end=offset+count;
            while(offset<end){
                if(prefixBytes<2){
                    length=(length<<8)|(data[offset++]&255);prefixBytes++;
                    if(prefixBytes<2)continue;
                    if(length<12||length>maximum)throw new IOException("Invalid DNS frame length");
                    message=new byte[length];
                }
                int n=Math.min(end-offset,length-used);
                System.arraycopy(data,offset,message,used,n);offset+=n;used+=n;
                if(used==length){byte[] complete=message;message=null;used=length=prefixBytes=0;receiver.accept(complete);}
            }
        }catch(IOException|RuntimeException e){failed=true;message=null;throw e;}
    }
    /** Bytes to finish the current prefix or message; caller may retain surplus. */
    public int bytesNeeded(){if(failed)throw new IllegalStateException("Framing failed");return prefixBytes<2?2-prefixBytes:length-used;}
    public boolean atBoundary(){return !failed&&prefixBytes==0;}
    public void endOfStream()throws IOException{if(!atBoundary()){failed=true;message=null;throw new IOException("Incomplete DNS frame");}}
    public static byte[] encode(byte[] wire){
        if(wire==null||wire.length<12||wire.length>65535)throw new IllegalArgumentException("DNS length");
        byte[] frame=new byte[wire.length+2];Dns.put(frame,0,wire.length);System.arraycopy(wire,0,frame,2,wire.length);return frame;
    }
}
