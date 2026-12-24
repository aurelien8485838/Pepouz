package fr.pepouz.app;

public final class MemoryAuditTest {
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    public static void main(String[] args){
        for(String bad:new String[]{null,"","-1","+1"," 1","1.0","9223372036854775808","999999999999999999999999"})require(MemoryAudit.parse(bad)==null);
        require(MemoryAudit.parse("0")==0);require(MemoryAudit.parse("9223372036854775807")==Long.MAX_VALUE);
        SelfTest.Report r=new SelfTest.Report();MemoryAudit.run(r,()->new String[]{"42",null,"0"});
        require(r.info==2&&r.skip==1&&r.fail==0);require(r.json().contains("LIVE_SNAPSHOT"));require(r.text().contains("summary.native-heap=0 Kio"));
        r=new SelfTest.Report();MemoryAudit.run(r,()->{throw new IllegalStateException("private");});require(r.skip==3&&!r.text().contains("private"));
        r=new SelfTest.Report();MemoryAudit.run(r,()->new String[]{"42"});require(r.skip==3);
        try{Thread.currentThread().interrupt();r=new SelfTest.Report();MemoryAudit.run(r,()->{throw new AssertionError("must not run");});require(r.skip==3&&Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        try{r=new SelfTest.Report();MemoryAudit.run(r,()->{Thread.currentThread().interrupt();return new String[]{"1","2","3"};});require(r.skip==3&&Thread.currentThread().isInterrupted());}finally{Thread.interrupted();}
        System.out.println("MemoryAuditTest OK");
    }
}
