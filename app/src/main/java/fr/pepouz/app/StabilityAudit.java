package fr.pepouz.app;

/** Passive campaign endpoints; never probes or changes the live tunnel. */
final class StabilityAudit {
    static final class Sample {
        final NetworkDiagnostics session;
        final HomeUiState state;
        final NetworkDiagnostics.PassiveTotals totals;
        final long elapsedMs;
        Sample(NetworkDiagnostics session, HomeUiState state, NetworkDiagnostics.PassiveTotals totals,long elapsedMs){
            this.session=session;this.state=state;this.totals=totals;this.elapsedMs=elapsedMs;
        }
    }
    interface Source { Sample sample() throws InterruptedException; }
    private static void add(SelfTest.Report r,String id,SelfTest.Status status,String detail){
        r.add(id,SelfTest.Scope.LIVE_SNAPSHOT,status,detail);
    }
    static void run(SelfTest.Report r,Sample start,Source source){
        Sample end=null;
        if(!Thread.currentThread().isInterrupted())try{end=source.sample();}
        catch(InterruptedException e){Thread.currentThread().interrupt();}
        catch(RuntimeException ignored){/* no private exception details */}
        boolean cancelled=Thread.currentThread().isInterrupted();
        if(cancelled||end==null||end.state==null){
            String reason=cancelled?"Annulé":"Instantané indisponible";
            for(String id:new String[]{"STAB-VPN","STAB-SESSION","STAB-DNS","STAB-PACKETS"})add(r,id,SelfTest.Status.SKIP,reason);
            return;
        }
        add(r,"STAB-VPN",end.state.warning()?SelfTest.Status.WARN:SelfTest.Status.INFO,
            "État interne final="+label(end.state)+"; ne prouve pas le passage TUN");
        boolean same=start!=null&&start.session!=null&&start.session==end.session;
        boolean comparable=same&&eligible(start.state)&&eligible(end.state)&&start.elapsedMs>=0&&end.elapsedMs>=start.elapsedMs;
        String endpoints="Début="+label(start==null?null:start.state)+"; fin="+label(end.state)+"; ";
        add(r,"STAB-SESSION",comparable?SelfTest.Status.INFO:SelfTest.Status.SKIP,
            endpoints+(comparable?"Même session aux deux bornes; intervalle ms="+(end.elapsedMs-start.elapsedMs)+"; continuité réseau non démontrée":
            start!=null&&start.session!=null&&end.session!=null&&!same?"Nouvelle session observée; cause et durée de reprise non déterminées":"Comparaison indisponible (session inactive, transition ou données manquantes)"));
        String unavailable="Compteurs non comparables ou indisponibles";
        if(!comparable||!valid(start.totals)||!valid(end.totals)||!monotonic(start.totals,end.totals)){
            add(r,"STAB-DNS",SelfTest.Status.SKIP,unavailable);add(r,"STAB-PACKETS",SelfTest.Status.SKIP,unavailable);return;
        }
        NetworkDiagnostics.PassiveTotals a=start.totals,b=end.totals;
        long total=b.total-a.total,blocked=b.blocked-a.blocked,failed=b.failed-a.failed;
        if(blocked>total||failed>total){add(r,"STAB-DNS",SelfTest.Status.SKIP,"Deltas DNS incohérents");}
        else if(total==0){add(r,"STAB-DNS",SelfTest.Status.SKIP,"Aucun traitement DNS terminé observé");}
        else add(r,"STAB-DNS",SelfTest.Status.INFO,"Traitements DNS terminés="+total+"; blocages="+blocked+"; échecs="+failed+"; sans seuil, livraison réseau non vérifiée");
        add(r,"STAB-PACKETS",SelfTest.Status.INFO,"Rejets de traitement="+(b.rejected-a.rejected)+"; abandons internes="+(b.lost-a.lost)+"; paquets invalides/non pris en charge="+(b.invalid-a.invalid)+"; sans seuil, pas de mesure de pertes réseau");
    }
    private static String label(HomeUiState s){return s==null?"INCONNU":s==HomeUiState.PAUSED?"INACTIF (cause non évaluée)":s.name();}
    private static boolean eligible(HomeUiState s){return s==HomeUiState.ACTIVE||s==HomeUiState.DEGRADED||s==HomeUiState.DNS_OUTAGE||s==HomeUiState.DNS_OUTAGE_UDP_ONLY;}
    private static boolean valid(NetworkDiagnostics.PassiveTotals a){return a!=null&&a.total>=0&&a.blocked>=0&&a.failed>=0&&a.blocked<=a.total&&a.failed<=a.total&&a.rejected>=0&&a.lost>=0&&a.invalid>=0;}
    private static boolean monotonic(NetworkDiagnostics.PassiveTotals a,NetworkDiagnostics.PassiveTotals b){
        // Saturated counters cannot supply exact deltas.
        return b.total>=a.total&&b.blocked>=a.blocked&&b.failed>=a.failed&&b.rejected>=a.rejected&&b.lost>=a.lost&&b.invalid>=a.invalid&&
            b.total<Long.MAX_VALUE&&b.blocked<Long.MAX_VALUE&&b.failed<Long.MAX_VALUE&&b.rejected<Long.MAX_VALUE&&b.lost<Long.MAX_VALUE&&b.invalid<Long.MAX_VALUE;
    }
}
