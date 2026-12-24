package fr.pepouz.app;
import java.io.*;
import javax.net.ssl.HttpsURLConnection;
// No network capability in this test. Any unexpected request fails immediately.
final class Net {
    static int requests;
    static final class Budget { Budget(int ms){} }
    static final class HttpStatusException extends IOException { final int status; HttpStatusException(int status){this.status=status;} }
    static HttpsURLConnection get(String url,boolean redirect,Budget budget)throws IOException{requests++;throw new AssertionError("unexpected network request");}
    static InputStream body(HttpsURLConnection c,Budget budget,int max)throws IOException{throw new AssertionError("unexpected network body");}
    static byte[] read(InputStream in,int max)throws IOException{
        try(InputStream s=in){byte[] b=s.readNBytes(max+1);if(b.length>max)throw new IOException("bounded receipt");return b;}
    }
    static void copy(InputStream in,OutputStream out,int max)throws IOException{throw new AssertionError("unexpected network download");}
}
