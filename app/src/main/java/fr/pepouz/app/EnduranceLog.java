package fr.pepouz.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Bounded local observation; samples are not proof of continuous availability. */
final class EnduranceLog {
    static final long MINUTE=60_000L, MAX_DURATION=24*60*MINUTE;
    static final int MAX_SAMPLES=291;
    /** Cadence anchored to the start, without catching up missed slots in bursts.
     * elapsed uses elapsedRealtime; no alarm or wake lock is introduced. */
    static long nextDelay(long elapsed,long duration,long interval){
        if(elapsed<0||duration<MINUTE||duration>MAX_DURATION||interval<MINUTE||interval>duration)throw new IllegalArgumentException("cadence");
        if(elapsed>=duration)return 0;
        return Math.min(duration-elapsed,interval-elapsed%interval);
    }
    private static long percentile(long[] sorted,int n,int percent){return n==0?-1:sorted[(n*percent+99)/100-1];}

    static final class Sample {
        final long elapsed, uptime, cpu, pss, javaHeap, nativeHeap, graphics, system, swap;
        final int battery; final boolean charging, vpn, recovering;
        final String tcp; final long tunnel, total, blocked, failed, rejected, lost, invalid, polls;
        Sample(long elapsed,long uptime,long cpu,long pss,long javaHeap,long nativeHeap,long graphics,long system,long swap,int battery,boolean charging,boolean vpn,boolean recovering,String tcp,long tunnel,long total,long blocked,long failed,long rejected,long lost,long invalid,long polls){
            this.elapsed=elapsed;this.uptime=uptime;this.cpu=cpu;this.pss=pss;this.javaHeap=javaHeap;this.nativeHeap=nativeHeap;this.graphics=graphics;this.system=system;this.swap=swap;this.battery=battery;this.charging=charging;this.vpn=vpn;this.recovering=recovering;this.tcp=tcp;this.tunnel=tunnel;this.total=total;this.blocked=blocked;this.failed=failed;this.rejected=rejected;this.lost=lost;this.invalid=invalid;this.polls=polls;
        }
    }
    private final long duration, interval;
    private final String version, startedUtc;
    private final List<Sample> samples=new ArrayList<>();
    private String status="EN COURS";
    private int sampleErrors;
    EnduranceLog(long duration,long interval,String version,String startedUtc){
        if(duration<MINUTE||duration>MAX_DURATION||interval<MINUTE||interval>duration||(duration+interval-1)/interval+2>MAX_SAMPLES)throw new IllegalArgumentException("duration/interval");
        this.duration=duration;this.interval=interval;this.version=version;this.startedUtc=startedUtc;
    }
    synchronized boolean add(Sample s){
        if(!running()||samples.size()>=MAX_SAMPLES||s.elapsed<0||s.uptime<0||s.cpu<0)return false;
        if(!samples.isEmpty()) {Sample p=samples.get(samples.size()-1);if(s.elapsed<p.elapsed||s.uptime<p.uptime||s.cpu<p.cpu||s.tunnel<p.tunnel)return false;}
        samples.add(s);return true;
    }
    synchronized void error(){if(running())sampleErrors++;}
    synchronized boolean running(){return "EN COURS".equals(status);}
    synchronized void finish(String reason){if(running())status=reason;}
    synchronized int count(){return samples.size();}
    synchronized String report(){
        StringBuilder b=new StringBuilder("ENDURANCE LOCALE v1\nVersion: ").append(version).append("\nDébut UTC: ").append(startedUtc).append("\nÉtat: ").append(status).append("\nDurée cible ms: ").append(duration).append("\nIntervalle cible ms: ").append(interval).append("\nÉchantillons: ").append(samples.size()).append("\nErreurs de prélèvement: ").append(sampleErrors).append('\n');
        if(samples.isEmpty())return b.append("Aucune mesure disponible.\n").toString();
        Sample first=samples.get(0),last=samples.get(samples.size()-1),prev=null;
        long min=Long.MAX_VALUE,max=-1,pssCount=0,maxGap=0,largeGaps=0,off=0,degraded=0,recovering=0,changes=0;
        long[] observed=new long[6]; long[] validPss=new long[samples.size()]; boolean charging=false,unknownBattery=false;
        for(Sample s:samples){
            if(s.pss>=0){min=Math.min(min,s.pss);max=Math.max(max,s.pss);validPss[(int)pssCount++]=s.pss;}
            if(!s.vpn)off++;if(s.vpn&&!"READY".equals(s.tcp))degraded++;if(s.recovering)recovering++;
            charging|=s.charging;unknownBattery|=s.battery<0;
            if(prev!=null){long gap=s.elapsed-prev.elapsed;maxGap=Math.max(maxGap,gap);if(gap>interval+interval/2)largeGaps++;
                if(s.tunnel!=prev.tunnel)changes+=s.tunnel-prev.tunnel;
                else {
                    observed[0]=addDelta(observed[0],prev.total,s.total);
                    observed[1]=addDelta(observed[1],prev.blocked,s.blocked);
                    observed[2]=addDelta(observed[2],prev.failed,s.failed);
                    observed[3]=addDelta(observed[3],prev.rejected,s.rejected);
                    observed[4]=addDelta(observed[4],prev.lost,s.lost);
                    observed[5]=addDelta(observed[5],prev.invalid,s.invalid);
                }
            }prev=s;
        }
        Arrays.sort(validPss,0,(int)pssCount);
        long elapsed=last.elapsed-first.elapsed,awake=last.uptime-first.uptime,cpu=last.cpu-first.cpu;
        b.append("Durée réellement observée ms: ").append(elapsed).append("\nTemps éveillé ms (uptime): ").append(awake).append("\nCPU processus ms: ").append(cpu);
        if(elapsed>0)b.append("\nCPU / temps écoulé (% d’un coeur, peut dépasser 100): ").append(String.format(Locale.ROOT,"%.3f",100.0*cpu/elapsed));
        b.append("\nPSS Kio début/fin/min/max: ").append(first.pss).append('/').append(last.pss).append('/').append(pssCount==0?-1:min).append('/').append(max)
            .append("\nPSS Kio P50/P95 (échantillons valides, non pondérés): ").append(percentile(validPss,(int)pssCount,50)).append('/').append(percentile(validPss,(int)pssCount,95))
            .append("\nÉchantillons PSS valides/total: ").append(pssCount).append('/').append(samples.size())
            .append("\nÉcart maximal entre échantillons ms: ").append(maxGap).append("\nIntervalles > 150% cadence: ").append(largeGaps)
            .append("\nÉchantillons VPN arrêté / TCP non READY avec VPN actif / reprise: ").append(off).append('/').append(degraded).append('/').append(recovering)
            .append("\nChangements de compteur tunnel observés: ").append(changes)
            .append("\nDeltas observés même tunnel (total/bloquées/échecs/rejets/pertes/invalides): ");
        for(int i=0;i<observed.length;i++){if(i>0)b.append('/');b.append(observed[i]);}
        b.append("\nBatterie téléphone début/fin (%): ").append(first.battery).append('/').append(last.battery).append("\nCharge branchée observée: ").append(charging).append("\nBatterie inconnue sur un échantillon: ").append(unknownBattery)
            .append("\nMesures brutes (ms, Kio, -1=indisponible; compteurs cumulés par tunnel):\n")
            .append("elapsed;uptime;cpu;pss;java;native;graphics;system;swap;battery;charging;vpn;reprise;tcp;tunnel;total;blocked;failed;rejected;lost;invalid;tcpPolls\n");
        for(Sample s:samples)b.append(s.elapsed-first.elapsed).append(';').append(s.uptime-first.uptime).append(';').append(s.cpu-first.cpu).append(';').append(s.pss).append(';').append(s.javaHeap).append(';').append(s.nativeHeap).append(';').append(s.graphics).append(';').append(s.system).append(';').append(s.swap).append(';').append(s.battery).append(';').append(s.charging).append(';').append(s.vpn).append(';').append(s.recovering).append(';').append(s.tcp).append(';').append(s.tunnel).append(';').append(s.total).append(';').append(s.blocked).append(';').append(s.failed).append(';').append(s.rejected).append(';').append(s.lost).append(';').append(s.invalid).append(';').append(s.polls).append('\n');
        return b.append("Limites: observations ponctuelles; aucune disponibilité continue garantie. Les changements entre prélèvements peuvent passer inaperçus. Les deltas entre tunnels différents sont exclus. Batterie globale, pas une mesure énergétique de Pépouz'. Veille et restrictions Android peuvent différer les prélèvements.\n").toString();
    }
    private static long addDelta(long sum,long previous,long current){
        if(previous<0||current<previous)return sum;
        long delta=current-previous;return Long.MAX_VALUE-sum<delta?Long.MAX_VALUE:sum+delta;
    }
}
