package fr.bloquepub.app;
import java.util.concurrent.*;
public final class DiagnosticsTest {
 static int checks;
 static void ok(boolean v){checks++;if(!v)throw new AssertionError("diagnostic check "+checks);}
 public static void main(String[] args)throws Exception{
  NetworkDiagnostics d=new NetworkDiagnostics();
  ok(!d.hasTunnel());ok(d.blockedForUi()==-1);ok(d.blocked()==0);
  NetworkDiagnostics tunnel=NetworkDiagnostics.forTunnel();
  ok(tunnel.hasTunnel());ok(tunnel.blockedForUi()==0);
  tunnel.complete(NetworkDiagnostics.UDP4,true,false,5);
  tunnel.complete(NetworkDiagnostics.TCP6,false,true,8);
  ok(tunnel.blockedForUi()==1);ok(tunnel.snapshot().completed()==2);ok(tunnel.snapshot().failed()==1);
  NetworkDiagnostics replacement=NetworkDiagnostics.forTunnel();
  ok(replacement.blockedForUi()==0);ok(tunnel.blockedForUi()==1);
  ok(new NetworkDiagnostics().blockedForUi()==-1);
  ok(NetworkDiagnostics.channel(false,4)==0);ok(NetworkDiagnostics.channel(false,6)==1);ok(NetworkDiagnostics.channel(true,4)==2);ok(NetworkDiagnostics.channel(true,6)==3);
  try{NetworkDiagnostics.channel(true,5);throw new AssertionError();}catch(IllegalArgumentException expected){ok(true);}
  for(int i=0;i<4;i++){d.complete(i,true,false,10);d.complete(i,false,true,30);d.rejected(i);d.dropped(i);}
  NetworkDiagnostics.Snapshot s=d.snapshot();ok(s.blocked()==4);
  for(int i=0;i<4;i++){ok(s.rows[i][0]==2);ok(s.rows[i][1]==1);ok(s.rows[i][2]==1);ok(s.mean(i)==20);ok(s.rows[i][4]==30);ok(s.rows[i][5]==1);ok(s.rows[i][6]==1);}
  s.rows[0][0]=999;ok(d.snapshot().rows[0][0]==2);
  d.sessions(4,8);d.sessions(6,-1);ok(d.snapshot().sessions[0]==4);ok(d.snapshot().sessions[1]==0);
  d.invalidPacket();ok(d.snapshot().invalidPackets==1);
  NetworkDiagnostics fresh=new NetworkDiagnostics();ok(fresh.snapshot().blocked()==0);ok(fresh.snapshot().mean(0)==0);
  d.complete(0,false,false,-5);ok(d.snapshot().mean(0)==13);d.complete(0,false,false,Long.MAX_VALUE);ok(d.snapshot().rows[0][4]==300000);
  ExecutorService pool=Executors.newFixedThreadPool(4);for(int c=0;c<4;c++){final int index=c;pool.execute(()->{for(int j=0;j<10000;j++)fresh.complete(index,true,false,1);});}pool.shutdown();ok(pool.awaitTermination(10,TimeUnit.SECONDS));ok(fresh.snapshot().blocked()==40000);for(int i=0;i<4;i++)ok(fresh.snapshot().rows[i][0]==10000);
  NetworkDiagnostics combined=new NetworkDiagnostics(), separate=new NetworkDiagnostics();
  for(int j=0;j<10000;j++){
   int family=j%2==0?4:6,count=j%9-2;
   combined.tcpCycle(family,count);separate.sessions(family,count);separate.tcpPoll(family);
   NetworkDiagnostics.Snapshot a=combined.snapshot(),b=separate.snapshot();
   ok(java.util.Arrays.equals(a.sessions,b.sessions)&&java.util.Arrays.equals(a.tcpPolls,b.tcpPolls));
  }
  NetworkDiagnostics concurrent=new NetworkDiagnostics();
  ExecutorService cycles=Executors.newFixedThreadPool(2);
  Future<?> f4=cycles.submit(()->{for(int j=1;j<=20000;j++)concurrent.tcpCycle(4,j%5);});
  Future<?> f6=cycles.submit(()->{for(int j=1;j<=20000;j++)concurrent.tcpCycle(6,j%5);});
  try{for(int j=0;j<10000;j++){
   NetworkDiagnostics.Snapshot a=concurrent.snapshot();
   ok(a.sessions[0]==a.tcpPolls[0]%5&&a.sessions[1]==a.tcpPolls[1]%5);
  }f4.get(10,TimeUnit.SECONDS);f6.get(10,TimeUnit.SECONDS);}
  finally{cycles.shutdownNow();}
  ok(concurrent.snapshot().tcpPolls[0]==20000&&concurrent.snapshot().tcpPolls[1]==20000);
  try{combined.tcpCycle(5,1);throw new AssertionError();}catch(IllegalArgumentException expected){ok(true);}
  // A concurrent report must never see a classified failure before or after
  // its corresponding completion; the production path publishes both together.
  NetworkDiagnostics failures=new NetworkDiagnostics();
  ExecutorService writers=Executors.newFixedThreadPool(2);
  Future<?> w1=writers.submit(()->{for(int j=0;j<20000;j++)failures.completeClassified(0,FilterIndex.Decision.ALLOW,true,1,NetworkDiagnostics.DnsFailure.SERVFAIL);});
  Future<?> w2=writers.submit(()->{for(int j=0;j<20000;j++)failures.completeClassified(3,FilterIndex.Decision.ALLOW,true,1,NetworkDiagnostics.DnsFailure.REFUSED);});
  try{for(int j=0;j<10000;j++){
   NetworkDiagnostics.Snapshot snap=failures.snapshot();
   ok(snap.failed()==snap.dnsFailures[NetworkDiagnostics.DnsFailure.SERVFAIL.ordinal()]+snap.dnsFailures[NetworkDiagnostics.DnsFailure.REFUSED.ordinal()]);
  }w1.get(10,TimeUnit.SECONDS);w2.get(10,TimeUnit.SECONDS);}
  finally{writers.shutdownNow();}
  ok(failures.snapshot().failed()==40000);
  System.out.println("Network diagnostics: "+checks+" assertions OK");
 }
}
