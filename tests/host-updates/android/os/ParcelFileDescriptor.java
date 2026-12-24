package android.os;
import java.io.*;
public final class ParcelFileDescriptor implements Closeable {
    public static final int MODE_READ_ONLY=0x10000000;
    private final FileInputStream in;
    private ParcelFileDescriptor(File f)throws FileNotFoundException{in=new FileInputStream(f);}
    public static ParcelFileDescriptor open(File f,int mode)throws FileNotFoundException{if(mode!=MODE_READ_ONLY)throw new AssertionError("write grant");return new ParcelFileDescriptor(f);}
    public byte[] readAllForTest()throws IOException{return in.readAllBytes();}
    @Override public void close()throws IOException{in.close();}
}
