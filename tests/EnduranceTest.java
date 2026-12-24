package fr.pepouz.app;

public final class EnduranceTest {
    private static int checks;
    private static void ok(boolean b){checks++;if(!b)throw new AssertionError("endurance "+checks);}
    private static EnduranceLog.Sample sample(long time,long tunnel,long total,long pss,int battery,boolean charging,boolean vpn,String tcp){return new EnduranceLog.Sample(time,time/2,time/100,pss,100,200,300,400,0,battery,charging,vpn,false,tcp,tunnel,total,total/2,0,0,0,total/4,total*2);}
    private static void contains(String report,String value){ok(report.contains(value));}
    public static void main(String[] args){
        long m=EnduranceLog.MINUTE;
        EnduranceLog log=new EnduranceLog(30*m,m,"test","UTC");
        ok(log.running());contains(log.report(),"Aucune mesure");
        ok(log.add(sample(1000,1,100,10000,80,false,true,"READY")));
        ok(log.add(sample(61000,1,120,8000,79,false,true,"READY")));
        ok(!log.add(sample(60000,1,121,7000,79,false,true,"READY")));
        ok(log.add(sample(181000,3,5,12000,78,true,false,"STOPPED")));
        ok(log.add(sample(241000,3,15,-1,-1,false,true,"DEGRADED")));
        ok(!log.add(sample(301000,2,20,9000,77,false,true,"READY")));
        log.error();log.finish("ARRÊT UTILISATEUR");ok(!log.running());ok(!log.add(sample(301000,3,20,9000,77,false,true,"READY")));log.error();log.finish("BAD");
        String r=log.report();contains(r,"État: ARRÊT UTILISATEUR");contains(r,"Échantillons: 4");contains(r,"Erreurs de prélèvement: 1");contains(r,"Durée réellement observée ms: 240000");contains(r,"Temps éveillé ms (uptime): 120000");contains(r,"CPU processus ms: 2400");contains(r,"1.000");contains(r,"PSS Kio début/fin/min/max: 10000/-1/8000/12000");contains(r,"Écart maximal entre échantillons ms: 120000");contains(r,"Intervalles > 150% cadence: 1");contains(r,"actif / reprise: 1/1/0");contains(r,"Changements de compteur tunnel observés: 2");contains(r,"(total/bloquées/échecs/rejets/pertes/invalides): 30/15/0/0/0/7");contains(r,"Batterie téléphone début/fin (%): 80/-1");contains(r,"Charge branchée observée: true");contains(r,"Batterie inconnue sur un échantillon: true");
        EnduranceLog day=new EnduranceLog(1440*m,5*m,"test","UTC");
        for(int i=0;i<=288;i++)ok(day.add(sample(i*5*m,1,i,-1,50,false,true,"READY")));
        ok(day.count()==289);contains(day.report(),"Durée réellement observée ms: 86400000");contains(day.report(),"PSS Kio début/fin/min/max: -1/-1/-1/-1");
        ok(day.add(sample(1440*m,1,288,100,50,false,true,"READY")));ok(day.add(sample(1440*m,1,288,100,50,false,true,"READY")));ok(!day.add(sample(1440*m,1,288,100,50,false,true,"READY")));ok(day.count()==EnduranceLog.MAX_SAMPLES);ok(day.report().length()<262144);
        for(long[] pair:new long[][]{{0,m},{1441*m,5*m},{30*m,0},{30*m,31*m},{1440*m,m}}){boolean rejected=false;try{new EnduranceLog(pair[0],pair[1],"test","UTC");}catch(IllegalArgumentException e){rejected=true;}ok(rejected);}
        System.out.println("Endurance log: "+checks+" assertions OK; simulated 24-hour series, gaps, resets, battery and bounds");
    }
}
