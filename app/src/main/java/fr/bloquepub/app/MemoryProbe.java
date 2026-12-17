package fr.bloquepub.app;

import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

/** Explicit one-shot measurement, retained only in process memory. No periodic service. */
final class MemoryProbe {
    static final long DELAY_MS=15000;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ProbeGate gate=new ProbeGate();
    private Runnable pending;
    private String before="",after="";
    private long hiddenAt,hiddenCpu;
    private NetworkDiagnostics tunnel;
    private boolean vpn;
    private NetworkDiagnostics.PassiveTotals polls;
    private String comparison="";
    private long foregroundAt;
    private Runnable statusListener;
    void setStatusListener(Runnable listener){statusListener=listener;}
    private void changed(){if(statusListener!=null)statusListener.run();}
    void arm(){
        if(gate.phase()==ProbeGate.Phase.BASELINE||gate.phase()==ProbeGate.Phase.ARMED)return;
        clearPending();long token=gate.arm();before="";after="";comparison="";changed();
        if(gate.phase()!=ProbeGate.Phase.BASELINE)return;
        new Thread(()->{
            String value=measure();long at=SystemClock.elapsedRealtime();
            main.post(()->{if(gate.baseline(token)){before=value;foregroundAt=at;changed();}});
        },"bp-memory-foreground").start();
    }
    void cancelUnfinished(){switch(gate.phase()){case BASELINE:case ARMED:case WAITING:case SAMPLING:gate.cancel();clearPending();changed();break;default:break;}}
    void started(){gate.start();if(gate.phase()==ProbeGate.Phase.CANCELLED)clearPending();changed();}
    void stopped(){boolean schedule=gate.stop();changed();if(!schedule)return;
        long token=gate.generation();hiddenAt=SystemClock.elapsedRealtime();hiddenCpu=android.os.Process.getElapsedCpuTime();
        tunnel=DnsVpn.diagnostics;vpn=DnsVpn.active;polls=tunnel.passiveTotals();
        pending=()->{pending=null;if(!gate.sample(token))return;changed();
            new Thread(()->{long at=SystemClock.elapsedRealtime(),cpu=android.os.Process.getElapsedCpuTime();
                NetworkDiagnostics d=DnsVpn.diagnostics;NetworkDiagnostics.PassiveTotals end=d.passiveTotals();boolean active=DnsVpn.active;String value=measure();
                main.post(()->{if(gate.finish(token)){after=value;boolean same=d==tunnel;
                    comparison="Intervalle masqué ms: "+(at-hiddenAt)+"\nCPU processus pendant intervalle ms: "+Math.max(0,cpu-hiddenCpu)
                        +"\nDélai mesure premier plan -> masquage ms: "+Math.max(0,hiddenAt-foregroundAt)
                        +"\nVPN début/fin: "+vpn+" / "+active+"\nMême compteur tunnel: "+same
                        +(same?"\nDelta cycles TCP IPv4/IPv6: "+(end.polls4-polls.polls4)+" / "+(end.polls6-polls.polls6):"");changed();}});
            },"bp-memory-background").start();
        };main.postDelayed(pending,DELAY_MS);
    }
    private void clearPending(){if(pending!=null){main.removeCallbacks(pending);pending=null;}}
    String status(){switch(gate.phase()){
        case BASELINE:return "Mesure au premier plan en cours. Restez sur cet écran.";
        case ARMED:return "Prêt : revenez à l’écran d’accueil du téléphone. Attendez au moins 20 secondes, puis rouvrez Pépouz'.";
        case WAITING:case SAMPLING:return "Mesure en arrière-plan en cours.";
        case DONE:return "Mesure premier plan / arrière-plan terminée. Exportez le rapport.";
        case CANCELLED:return "Mesure annulée (écran rouvert trop tôt ou premier plan interrompu). Relancez-la.";
        default:return "Aucune mesure comparative demandée.";
    }}
    String report(){return "MESURE COMPARATIVE VOLONTAIRE (processus, non persistée)\nÉtat: "+gate.phase()+"\n"+status()
        +(before.isEmpty()?"":"\nContexte : centre de tests expérimental après campagne ; PSS du processus entier, pas une mesure de l’accueil ni du moteur isolé.\nPremier plan (Kio): "+before)+(after.isEmpty()?"":"\nÉcrans Pépouz' masqués (Kio): "+after)
        +(comparison.isEmpty()?"":"\n"+comparison)+"\nLa mesure ne force pas le GC et ne distingue pas la consommation énergétique de Pépouz'.\n";}
    private static String measure(){try{Debug.MemoryInfo m=new Debug.MemoryInfo();Debug.getMemoryInfo(m);
        StringBuilder s=new StringBuilder();for(String key:new String[]{"summary.total-pss","summary.java-heap","summary.native-heap","summary.graphics","summary.system","summary.total-swap"}){
            if(s.length()>0)s.append(" | ");s.append(key).append('=').append(m.getMemoryStat(key));}return s.toString();
    }catch(RuntimeException e){return "indisponible: "+e.getClass().getSimpleName();}}
}
