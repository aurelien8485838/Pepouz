package fr.bloquepub.app;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;

/* Debug build only: fixed public demonstration domains. */
final class DohRecipe {
    private static byte[] query(String name,int type)throws Exception {
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        out.writeShort(1234);out.writeShort(0x0100);out.writeShort(1);
        out.writeShort(0);out.writeShort(0);out.writeShort(0);
        for(String label:name.split("\\.")){
            byte[] ascii=label.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            out.writeByte(ascii.length);out.write(ascii);
        }
        out.writeByte(0);out.writeShort(type);out.writeShort(1);
        return bytes.toByteArray();
    }
    // Strict check of the single IPv4 substitution answer observed in host recipes.
    // Unknown responses or changes to provider policy are inconclusive, never a pass.
    private static boolean substitution(byte[] q,byte[] r,int[] address){
        int p=q.length;
        if(!Dns.validResponse(q,r)||(r[3]&15)!=0||r[6]!=0||r[7]!=1||r.length<p+16)return false;
        if((r[p]&255)!=192||(r[p+1]&255)!=12)return false;
        if(r[p+2]!=0||r[p+3]!=1||r[p+4]!=0||r[p+5]!=1||r[p+10]!=0||r[p+11]!=4)return false;
        for(int i=0;i<4;i++)if((r[p+12+i]&255)!=address[i])return false;
        return true;
    }
    // Only fixed demonstration traffic: classify failures without recording URLs,
    // response bodies, certificate subjects or arbitrary exception messages.
    private static String quadDiagnostic(Exception e){
        if(e instanceof Net.HttpStatusException)return "HTTP_"+((Net.HttpStatusException)e).status;
        if(e instanceof javax.net.ssl.SSLException)return "TLS_"+e.getClass().getSimpleName();
        if(e instanceof java.net.UnknownHostException)return "BOOTSTRAP_DNS";
        if(e instanceof java.net.SocketTimeoutException)return "TIMEOUT";
        if(e instanceof java.net.ConnectException)return "CONNECT";
        String message=e.getMessage();
        if("Type DNS invalide".equals(message))return "MIME";
        if("Réponse HTTP vieillie non acceptée".equals(message))return "HTTP_AGE";
        if("Réponse DNS invalide".equals(message))return "DNS_WIRE";
        if("no positive answer".equals(message))return "NO_POSITIVE_ANSWER";
        if("differential not demonstrated".equals(message))return "POLICY_DIFFERENTIAL";
        if("failover verification failed".equals(message))return "FAILOVER_POLICY";
        return e.getClass().getSimpleName();
    }
    // Exercise the same Android/Linux wake mechanism as the production TUN poll,
    // with an unrelated data descriptor and both pre-poll and concurrent close.
    private static void testReaderWake()throws Exception{
        for(boolean closeBeforePoll:new boolean[]{true,false}){
            android.os.ParcelFileDescriptor[] data=android.os.ParcelFileDescriptor.createPipe();
            try(android.os.ParcelFileDescriptor dataRead=data[0];android.os.ParcelFileDescriptor dataWrite=data[1]){
                android.os.ParcelFileDescriptor[] signal=android.os.ParcelFileDescriptor.createPipe();
                try(android.os.ParcelFileDescriptor signalRead=signal[0];android.os.ParcelFileDescriptor signalWrite=signal[1]){
                    android.system.StructPollfd ready=new android.system.StructPollfd(),stop=new android.system.StructPollfd();
                    ready.fd=dataRead.getFileDescriptor();stop.fd=signalRead.getFileDescriptor();
                    ready.events=stop.events=(short)android.system.OsConstants.POLLIN;
                    java.util.concurrent.CountDownLatch entering=new java.util.concurrent.CountDownLatch(1);
                    java.util.concurrent.FutureTask<Boolean> result=new java.util.concurrent.FutureTask<>(()->{
                        entering.countDown();
                        int n=android.system.Os.poll(new android.system.StructPollfd[]{ready,stop},-1);
                        return n==1&&ready.revents==0&&(stop.revents&android.system.OsConstants.POLLHUP)!=0;
                    });
                    if(closeBeforePoll)signalWrite.close();
                    Thread reader=new Thread(result,"bp-recipe-wake");reader.setDaemon(true);reader.start();
                    try{
                        if(!entering.await(3,java.util.concurrent.TimeUnit.SECONDS))throw new java.io.IOException("reader start");
                        if(!closeBeforePoll)signalWrite.close();
                        if(!result.get(3,java.util.concurrent.TimeUnit.SECONDS))throw new java.io.IOException("reader wake");
                    }finally{result.cancel(true);}
                }
            }
        }
    }
    static String run(android.content.Context target){
        StringBuilder report=new StringBuilder();
        try{testReaderWake();report.append("PASS private TUN wake descriptor (before/during poll)\n");}
        catch(Exception e){return report.append("FAIL TUN wake descriptor ").append(e.getClass().getSimpleName()).append('\n').toString();}
        // Diagnostics for the fixed test endpoints only. No user identifiers,
        // traffic, exception messages or changes to network security settings.
        report.append("target INTERNET granted=").append(target.checkSelfPermission(android.Manifest.permission.INTERNET)==android.content.pm.PackageManager.PERMISSION_GRANTED).append('\n');
        try{
            android.net.ConnectivityManager cm=target.getSystemService(android.net.ConnectivityManager.class);
            android.net.Network network=cm.getActiveNetwork();
            android.net.NetworkCapabilities caps=network==null?null:cm.getNetworkCapabilities(network);
            report.append("active network=").append(network!=null)
                  .append(" internet=").append(caps!=null&&caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET))
                  .append(" validated=").append(caps!=null&&caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)).append('\n');
        }catch(Exception e){report.append("network diagnostic ").append(e.getClass().getSimpleName()).append('\n');}
        for(String host:new String[]{"security.cloudflare-dns.com","doh.cleanbrowsing.org"}){
            try{
                report.append("bootstrap ").append(host).append(" addresses=")
                      .append(java.net.InetAddress.getAllByName(host).length).append('\n');
            }catch(Exception e){report.append("bootstrap failed ").append(host).append(' ').append(e.getClass().getSimpleName()).append('\n');}
        }
        // Alternative-provider experiments remain in historical commits. The
        // delivery recipe exercises only the selected France candidate pair.
        report.append("Alternative DNS candidates: not selected for delivery recipe\n");
        int primaryBenign=0, backupBenign=0, primaryProtection=0, backupProtection=0;
        for(boolean secondary:new boolean[]{false,true}){
            for(String name:new String[]{"example.com","www.iana.org"}){
                for(int type:new int[]{1,28}){
                    long start=android.os.SystemClock.elapsedRealtime();
                    try{
                        byte[] q=query(name,type);
                        byte[] answer=Net.probeEndpoint(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,secondary);
                        byte[] control=Net.probeEndpoint(q,Net.DnsProfile.STANDARD,false);
                        if((answer[3]&15)!=0||((answer[6]&255)<<8|(answer[7]&255))==0||
                           (control[3]&15)!=0||((control[6]&255)<<8|(control[7]&255))==0)
                            throw new java.io.IOException("no positive answer");
                        if(secondary)backupBenign++;else primaryBenign++;
                        report.append("PASS");
                    }catch(Exception e){report.append("FAIL ").append(e.getClass().getSimpleName());}
                    report.append(" secondary=").append(secondary).append(" name=").append(name)
                          .append(" type=").append(type).append(" ms=")
                          .append(android.os.SystemClock.elapsedRealtime()-start).append('\n');
                }
            }
        }
        try{
            byte[] q=query("malware.testcategory.com",1);
            byte[] answer=Net.probeEndpoint(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,false);
            byte[] control=Net.probeEndpoint(q,Net.DnsProfile.STANDARD,false);
            if(!substitution(q,answer,new int[]{0,0,0,0})||(control[3]&15)!=0||
               ((control[6]&255)<<8|(control[7]&255))==0||substitution(q,control,new int[]{0,0,0,0}))
                throw new java.io.IOException("substitution not demonstrated");
            primaryProtection++;
            report.append("PASS Cloudflare protection\n");
        }catch(Exception e){report.append("INCONCLUSIVE Cloudflare protection ").append(e.getClass().getSimpleName()).append('\n');}
        for(String name:new String[]{"sub19.blocked-site-hole-cert.pl","sub21.blocked-site-hole-cert.pl"}){
            for(int type:new int[]{1,28}){
                try{
                    byte[] q=query(name,type);
                    byte[] answer=Net.probeEndpoint(q,Net.DnsProfile.PROTECTIVE_CANDIDATE,true);
                    byte[] control=Net.probeEndpoint(q,Net.DnsProfile.STANDARD,false);
                    if((answer[3]&15)!=3||answer[6]!=0||answer[7]!=0||
                       (control[3]&15)!=0||((control[6]&255)<<8|(control[7]&255))==0)
                        throw new java.io.IOException("differential not demonstrated");
                    backupProtection++;
                    report.append("PASS");
                }catch(Exception e){report.append("INCONCLUSIVE ").append(e.getClass().getSimpleName());}
                report.append(" CleanBrowsing protection name=").append(name).append(" type=").append(type).append('\n');
            }
        }
        report.append("Cloudflare benign=").append(primaryBenign).append("/4 protection=").append(primaryProtection).append("/1\n");
        report.append("CleanBrowsing benign=").append(backupBenign).append("/4 protection=").append(backupProtection).append("/4\n");
        // Exercise the runtime profile factory with controlled transport faults.
        // Only the primary failure is injected in the first two scenarios;
        // the secondary uses the actual Android HTTPS/TLS implementation.
        int routing=0;
        H4Admission.Outcome review=H4Admission.evaluateV12(true,false,true,true,true,true);
        final String primary="https://security.cloudflare-dns.com/dns-query";
        final String backup="https://doh.cleanbrowsing.org/doh/security-filter/";
        for(String name:new String[]{"example.com","sub19.blocked-site-hole-cert.pl"}){
            java.util.List<String> calls=new java.util.ArrayList<>();
            try{
                byte[] q=query(name,1);
                Resolver.Upstream upstream=Net.protectiveUpstream(review,(url,request,budget)->{
                    calls.add(url);
                    if(url.equals(primary))throw new java.net.SocketTimeoutException("injected primary outage");
                    if(!url.equals(backup))throw new java.io.IOException("unexpected route");
                    return Net.exchangeDns(url,request,budget);
                });
                byte[] answer=upstream.resolve(q);
                boolean benign=name.equals("example.com");
                int count=((answer[6]&255)<<8)|(answer[7]&255);
                if(!calls.equals(java.util.Arrays.asList(primary,backup))||
                   !Dns.validResponse(q,answer)||
                   !(benign?((answer[3]&15)==0&&count>0):((answer[3]&15)==3&&count==0)))
                    throw new java.io.IOException("failover verification failed");
                routing++;
                report.append("PASS injected primary outage; real secondary name=").append(name).append('\n');
            }catch(Exception e){report.append("FAIL failover ").append(e.getClass().getSimpleName()).append('\n');}
        }
        try{
            byte[] q=query("example.com",1);
            java.util.List<String> calls=new java.util.ArrayList<>();
            Resolver.Upstream upstream=Net.protectiveUpstream(review,(url,request,budget)->{
                calls.add(url);throw new java.io.IOException("injected outage");
            });
            boolean failed=false;
            try{upstream.resolve(q);}catch(java.io.IOException expected){failed=true;}
            if(!failed||!calls.equals(java.util.Arrays.asList(primary,backup)))
                throw new java.io.IOException("unexpected fallback");
            routing++;
            report.append("PASS injected dual outage; no unfiltered route\n");
        }catch(Exception e){report.append("FAIL dual outage ").append(e.getClass().getSimpleName()).append('\n');}
        try{
            byte[] q=query("malware.testcategory.com",1);
            java.util.List<String> calls=new java.util.ArrayList<>();
            Resolver.Upstream upstream=Net.protectiveUpstream(review,(url,request,budget)->{
                calls.add(url);
                if(!url.equals(primary))throw new java.io.IOException("unexpected policy retry");
                return Net.exchangeDns(url,request,budget);
            });
            if(!substitution(q,upstream.resolve(q),new int[]{0,0,0,0})||
               !calls.equals(java.util.Collections.singletonList(primary)))
                throw new java.io.IOException("policy response not preserved");
            routing++;
            report.append("PASS real primary policy response; no fallback\n");
        }catch(Exception e){report.append("FAIL policy route ").append(e.getClass().getSimpleName()).append('\n');}
        report.append("Protective routing=").append(routing).append("/4\n");
        // Check the actual tunnel factory in the explicitly opted-in APK.
        if(BuildConfig.VPN_RECIPE_ROUTE){
            int tunnelFactory=0;
            try{
                if(!BuildConfig.DEBUG||H4Admission.APPROVED_ROUTE||!H4Admission.routeEnabled(true))
                    throw new java.io.IOException("invalid recipe admission");
                byte[] q=query("malware.testcategory.com",1);
                byte[] answer=H4Admission.tunnelUpstream(true,false,true).resolve(q);
                if(!substitution(q,answer,new int[]{0,0,0,0}))
                    throw new java.io.IOException("protective factory not filtering");
                tunnelFactory++;
                byte[] control=H4Admission.tunnelUpstream(false,false,true).resolve(q);
                if(!Dns.validResponse(q,control)||(control[3]&15)!=0||
                   ((control[6]&255)<<8|(control[7]&255))==0||substitution(q,control,new int[]{0,0,0,0}))
                    throw new java.io.IOException("standard choice not demonstrated");
                tunnelFactory++;
                boolean refused=false;
                try{H4Admission.tunnelUpstream(true,true,true).resolve(q);}
                catch(java.io.IOException expected){refused=true;}
                if(!refused)throw new java.io.IOException("exception bypass");
                tunnelFactory++;
            }catch(Exception e){report.append("FAIL tunnel factory ").append(e.getClass().getSimpleName()).append('\n');}
            report.append("Tunnel factory=").append(tunnelFactory).append("/3\n");
            if(tunnelFactory!=3)return report.toString();
            report.append("PEPOUZ_VPN_FACTORY_PASS\n");
        }

        if(primaryBenign==4&&backupBenign==4&&primaryProtection==1&&backupProtection==4&&routing==4)
            report.append("PEPOUZ_DOH_RECIPE_PASS\n");
        return report.toString();
    }
}
