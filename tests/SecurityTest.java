package fr.pepouz.app;
import java.net.URL;
import java.util.Arrays;
import java.util.Random;
public final class SecurityTest {
 static int checks;
 static void ok(boolean b){if(!b)throw new AssertionError("Security check "+(checks+1));checks++;}
 public static void main(String[] args)throws Exception{
  byte[] q=NetworkTest.query(),r=NetworkTest.answer(q,60);int p=q.length;
  ok(Dns.validResponse(q,r));ok(Dns.validResponse(q,Dns.error(q,Dns.question(q),3)));
  for(int n=p;n<r.length;n++)ok(!Dns.validResponse(q,Arrays.copyOf(r,n)));
  ok(!Dns.validResponse(q,Arrays.copyOf(r,r.length+1)));
  byte[] b=r.clone();Dns.put(b,6,65535);ok(!Dns.validResponse(q,b));
  b=r.clone();Dns.put(b,p+10,65535);ok(!Dns.validResponse(q,b));
  b=r.clone();b[p]=(byte)0xc0;b[p+1]=(byte)p;ok(!Dns.validResponse(q,b));
  b=r.clone();b[p]=(byte)0xc0;b[p+1]=0;ok(!Dns.validResponse(q,b));
  b=r.clone();Dns.put(b,8,1);ok(!Dns.validResponse(q,b));
  b=r.clone();Dns.put(b,10,1);ok(!Dns.validResponse(q,b));
  b=r.clone();b[2]|=2;ok(Dns.validResponse(q,b));
  ok(Net.freshAge(null));ok(Net.freshAge("0"));ok(Net.freshAge("00"));
  for(String age:new String[]{"", "1", "-1", "+0", "NaN", "0, 0", "999999999999999999999"})ok(!Net.freshAge(age));
  for(String url:new String[]{"https://github.com/x","https://objects.githubusercontent.com/x","https://release-assets.githubusercontent.com:443/x"})ok(Net.releaseRedirect(new URL(url)));
  for(String url:new String[]{"http://github.com/x","https://github.com.evil.example/x","https://github.com@evil.example/x","https://a@github.com/x","https://github.com:444/x","https://github.com/x#fragment"})ok(!Net.releaseRedirect(new URL(url)));
  Random rng=new Random(160);for(int i=0;i<20000;i++){byte[] f=Arrays.copyOf(r,p+rng.nextInt(128));rng.nextBytes(f);System.arraycopy(r,0,f,0,p);Dns.validResponse(q,f);ok(true);}
  System.out.println("DNS envelope and HTTPS security: "+checks+" assertions OK");
 }
}
