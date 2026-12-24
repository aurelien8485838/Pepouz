package fr.pepouz.app;

import java.util.Random;

/** Deterministic host tests; not an Android power or latency benchmark. */
public final class BetaMeasurementTest {
    private static int checks;
    private static void ok(boolean b){if(!b)throw new AssertionError("beta measurement "+(checks+1));checks++;}
    private static void compare(NetworkDiagnostics d){
        NetworkDiagnostics.Snapshot s=d.snapshot();NetworkDiagnostics.PassiveTotals p=d.passiveTotals();
        long total=0,blocked=0,failed=0,rejected=0,lost=0;
        for(long[] r:s.rows){total+=r[0];blocked+=r[1];failed+=r[2];rejected+=r[5];lost+=r[6];}
        ok(p.total==total&&p.blocked==blocked&&p.failed==failed&&p.rejected==rejected&&p.lost==lost);
        ok(p.invalid==s.invalidPackets&&p.polls4==s.tcpPolls[0]&&p.polls6==s.tcpPolls[1]&&p.polls()==s.tcpPolls[0]+s.tcpPolls[1]);
    }
    private static EnduranceLog.Sample sample(long time,long pss){return new EnduranceLog.Sample(time,time/2,0,pss,0,0,0,0,0,50,false,true,false,"READY",1,0,0,0,0,0,0,0);}
    private static EnduranceLog.Sample counter(long t,long tunnel,long v){return new EnduranceLog.Sample(t,t/2,0,100,0,0,0,0,0,50,false,true,false,"READY",tunnel,v,v,v,v,v,v,v);}
    public static void main(String[] args){
        NetworkDiagnostics d=new NetworkDiagnostics();compare(d);Random r=new Random(190);
        for(int i=0;i<1000;i++){
            int c=r.nextInt(4);d.complete(c,r.nextBoolean(),r.nextBoolean(),r.nextInt(1000));
            d.rejected(r.nextInt(4));d.dropped(r.nextInt(4));d.invalidPacket();d.tcpPoll(r.nextBoolean()?4:6);compare(d);
        }
        NetworkDiagnostics.PassiveTotals old=d.passiveTotals();d.complete(0,true,false,0);ok(d.passiveTotals().total==old.total+1);ok(d.passiveTotals().blocked==old.blocked+1);
        long m=EnduranceLog.MINUTE;
        for(long duration:new long[]{30*m,120*m,1440*m}){
            long interval=duration==30*m?m:5*m;
            ok(EnduranceLog.nextDelay(0,duration,interval)==interval);
            ok(EnduranceLog.nextDelay(interval-1,duration,interval)==1);
            ok(EnduranceLog.nextDelay(interval,duration,interval)==interval);
            ok(EnduranceLog.nextDelay(3*interval+1234,duration,interval)==interval-1234);
            ok(EnduranceLog.nextDelay(duration-1,duration,interval)==1);
            ok(EnduranceLog.nextDelay(duration,duration,interval)==0);
            ok(EnduranceLog.nextDelay(duration+interval,duration,interval)==0);
            // No drift from sample processing and no burst after a missed slot.
            long time=0;int samples=1;
            while(time<duration){long processing=1234;long elapsed=time+processing;time=elapsed+EnduranceLog.nextDelay(elapsed,duration,interval);samples++;ok(time%interval==0||time==duration);}
            ok(samples==duration/interval+1);
        }
        EnduranceLog log=new EnduranceLog(30*m,m,"test","UTC");
        long[] pss={-1,400,100,200,300};for(int i=0;i<pss.length;i++)ok(log.add(sample(i*m,pss[i])));
        String report=log.report();ok(report.contains("PSS Kio P50/P95 (échantillons valides, non pondérés): 200/400"));ok(report.contains("Échantillons PSS valides/total: 4/5"));
        EnduranceLog unknown=new EnduranceLog(30*m,m,"test","UTC");ok(unknown.add(sample(0,-1)));ok(unknown.report().contains("PSS Kio P50/P95 (échantillons valides, non pondérés): -1/-1"));
        EnduranceLog counters=new EnduranceLog(30*m,m,"test","UTC");
        ok(counters.add(counter(0,1,0)));ok(counters.add(counter(m,1,Long.MAX_VALUE)));ok(counters.add(counter(2*m,2,0)));ok(counters.add(counter(3*m,2,1)));
        String max=Long.toString(Long.MAX_VALUE);ok(counters.report().contains("(total/bloquées/échecs/rejets/pertes/invalides): "+String.join("/",max,max,max,max,max,max)));
        System.out.println("Beta measurement: "+checks+" assertions OK; 1000 differential aggregate samples, anchored cadence, PSS percentiles");
    }
}
