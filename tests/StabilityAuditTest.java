package fr.pepouz.app;

public final class StabilityAuditTest {
    private static void check(boolean b){if(!b)throw new AssertionError();}
    private static StabilityAudit.Sample sample(NetworkDiagnostics n,HomeUiState s){return new StabilityAudit.Sample(n,s,n.passiveTotals(),100);}
    private static SelfTest.Report run(StabilityAudit.Sample a,StabilityAudit.Source b){SelfTest.Report r=new SelfTest.Report();StabilityAudit.run(r,a,b);return r;}
    public static void main(String[] args){
        NetworkDiagnostics n=new NetworkDiagnostics();StabilityAudit.Sample a=sample(n,HomeUiState.ACTIVE);
        n.complete(0,true,false,1);n.complete(1,false,true,2);n.rejected(0);n.dropped(1);n.invalidPacket();
        SelfTest.Report r=run(a,()->sample(n,HomeUiState.ACTIVE));
        check(r.info==4&&r.fail==0&&r.text().contains("Traitements DNS terminés=2; blocages=1; échecs=1")&&r.text().contains("Rejets de traitement=1; abandons internes=1; paquets invalides/non pris en charge=1"));
        r=run(a,()->sample(n,HomeUiState.DEGRADED));check(r.warn==1&&r.info==3);
        r=run(a,()->sample(n,HomeUiState.DNS_OUTAGE));check(r.warn==1);
        r=run(a,()->sample(n,HomeUiState.DNS_OUTAGE_UDP_ONLY));check(r.warn==1);
        r=run(a,()->sample(n,HomeUiState.STARTING));check(r.skip==3&&r.warn==0);
        r=run(a,()->sample(n,HomeUiState.RECONNECTING));check(r.skip==3&&r.warn==0);
        r=run(a,()->sample(new NetworkDiagnostics(),HomeUiState.ACTIVE));check(r.skip==3&&r.text().contains("Nouvelle session observée"));
        r=run(a,()->sample(n,HomeUiState.PAUSED));check(r.skip==3&&r.text().contains("INACTIF (cause non évaluée)"));
        r=run(a,()->sample(n,HomeUiState.TRANSITION));check(r.skip==3&&r.warn==0);
        r=run(sample(n,HomeUiState.STARTING),()->sample(n,HomeUiState.ACTIVE));check(r.skip==3);
        r=run(null,()->sample(n,HomeUiState.ACTIVE));check(r.skip==3);
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,null,100));check(r.skip==2);
        r=run(a,()->new StabilityAudit.Sample(null,HomeUiState.ACTIVE,n.passiveTotals(),100));check(r.skip==3);
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,new NetworkDiagnostics.PassiveTotals(-1,0,0,0,0,0,0,0),100));check(r.skip==2);
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,n.passiveTotals(),99));check(r.skip==3);
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,n.passiveTotals(),150));check(r.info==4&&r.text().contains("intervalle ms=50"));
        r=run(sample(n,HomeUiState.ACTIVE),()->sample(n,HomeUiState.ACTIVE));check(r.skip==1&&r.info==3);
        r=run(sample(n,HomeUiState.ACTIVE),()->a);check(r.skip==2);
        r=run(a,()->null);check(r.skip==4);
        r=run(a,()->{throw new IllegalStateException("private");});check(r.skip==4&&!r.text().contains("private"));
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,new NetworkDiagnostics.PassiveTotals(Long.MAX_VALUE,0,0,0,0,0,0,0),100));check(r.skip==2);
        r=run(a,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,new NetworkDiagnostics.PassiveTotals(1,2,0,0,0,0,0,0),100));check(r.skip==2);
        StabilityAudit.Sample old=new StabilityAudit.Sample(n,HomeUiState.ACTIVE,new NetworkDiagnostics.PassiveTotals(10,0,0,0,0,0,0,0),100);
        r=run(old,()->new StabilityAudit.Sample(n,HomeUiState.ACTIVE,new NetworkDiagnostics.PassiveTotals(11,2,0,0,0,0,0,0),101));check(r.skip==1&&r.text().contains("Deltas DNS incohérents"));
        try{r=run(a,()->{Thread.currentThread().interrupt();return sample(n,HomeUiState.ACTIVE);});check(r.skip==4&&Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        try{r=run(a,()->{throw new InterruptedException();});check(r.skip==4&&Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        try{Thread.currentThread().interrupt();r=run(a,()->{throw new AssertionError();});check(r.skip==4);}finally{Thread.interrupted();}
        System.out.println("StabilityAuditTest OK");
    }
}
