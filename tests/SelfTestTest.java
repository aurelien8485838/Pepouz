package fr.pepouz.app;
import java.io.*;
import java.net.SocketTimeoutException;
import java.nio.file.*;
public final class SelfTestTest {
    private static void require(boolean value,String label){if(!value)throw new AssertionError(label);}
    public static void main(String[] args)throws Exception{
        SelfTest.Report report=new SelfTest.Report();
        RuleParser.Parsed p=RuleParser.parseBoth(Files.newInputStream(Paths.get("app/src/main/assets/domains.txt")));
        SelfTest.offline(report,p,n->p.deny.contains(n));
        SelfTest.network(report,q->{throw new AssertionError("network must not be used");},()->0,false);
        if(report.pass!=22||report.fail!=0||report.skip!=2||report.info!=1)throw new AssertionError(report.text());
        String offline=report.json();
        String[] added={"FILTER-BOUNDARY","DNS-TRUNCATED-REPLY","UDP-REJECT-IP4","UDP-REJECT-IP6","CACHE-ISOLATION","CACHE-INVALIDATION","CACHE-BOUND","POLICY-RECHECK","TCP-EOF","TCP-PIPELINE-FRAME"};
        for(String id:added)require(offline.contains("\"id\":\""+id+"\",\"scope\":\"SYNTHETIC\",\"status\":\"PASS\""),"new test "+id);
        SelfTest.Report cancelled=new SelfTest.Report();
        try{Thread.currentThread().interrupt();SelfTest.offline(cancelled,p,n->{throw new AssertionError("live must not run");});require(cancelled.skip==23&&cancelled.pass==0&&cancelled.fail==0,"cancelled suite");
            for(String id:added)require(cancelled.json().contains("\"id\":\""+id+"\",\"scope\":\"SYNTHETIC\",\"status\":\"SKIP\""),"cancelled test "+id);
        }finally{Thread.interrupted();}

        require(offline.contains("\"id\":\"FILTER-LIVE\",\"scope\":\"LIVE_SNAPSHOT\",\"status\":\"INFO\""),"live observation scope");
        for(int type:new int[]{1,28})require(offline.contains("\"id\":\"DOH-"+type+"\",\"scope\":\"NETWORK_OUTSIDE_TUNNEL\",\"status\":\"SKIP\",\"duration_ms\":null"),"stable skipped network identity");
        SelfTest.Report n=new SelfTest.Report();SelfTest.network(n,SelfTest::answer,()->0,true);
        if(n.pass!=2||n.fail!=0)throw new AssertionError(n.text());
        require(n.json().contains("\"id\":\"DOH-1\",\"scope\":\"NETWORK_OUTSIDE_TUNNEL\",\"status\":\"PASS\""),"network scope");
        SelfTest.Report bad=new SelfTest.Report();SelfTest.network(bad,q->new byte[0],()->0,true);
        if(bad.fail!=2)throw new AssertionError(bad.text());
        SelfTest.Report escaping=new SelfTest.Report();
        escaping.add("QUOTE",SelfTest.Status.WARN,"\"\\\n\t\r\b\f\u0000é😀");
        String expected="{\"schema\":\"pepouz.selftest.v1\",\"summary\":{\"pass\":0,\"fail\":0,\"skip\":0,\"warn\":1,\"info\":0},\"tests\":[{\"id\":\"QUOTE\",\"scope\":\"SYNTHETIC\",\"status\":\"WARN\",\"duration_ms\":null,\"detail\":\"\\\"\\\\\\u000a\\u0009\\u000d\\u0008\\u000c\\u0000é\\ud83d\\ude00\"}]}";
        require(escaping.json().equals(expected),"JSON escape and schema");
        require(escaping.text().contains("1 WARN"),"text warning summary");
        SelfTest.Report failure=new SelfTest.Report();
        failure.check("TIMEOUT",()->{throw new SocketTimeoutException("private error detail");});
        require(failure.fail==1&&failure.skip==0,"ordinary timeout is failure");
        require(!failure.json().contains("private error detail"),"no exception message leakage");
        require(failure.json().matches("(?s).*\\\"duration_ms\\\":[0-9]+,.*"),"numeric failure duration");
        SelfTest.Report interrupted=new SelfTest.Report();
        try{
            interrupted.check("INTERRUPTED",()->{throw new InterruptedException("private error detail");});
            require(Thread.currentThread().isInterrupted(),"interrupt restored");
            interrupted.check("NOT-STARTED",()->{throw new AssertionError("must not run");});
            require(interrupted.skip==2&&interrupted.fail==0&&interrupted.pass==0,"interruption counted as skip");
            require(interrupted.json().contains("\"id\":\"NOT-STARTED\",\"scope\":\"SYNTHETIC\",\"status\":\"SKIP\",\"duration_ms\":null"),"not-started duration absent");
        }finally{Thread.interrupted();}
        SelfTest.Report io=new SelfTest.Report();
        try{
            io.check("INTERRUPTED-IO",()->{Thread.currentThread().interrupt();throw new InterruptedIOException();});
            require(io.skip==1&&io.fail==0,"interrupted I/O");
        }finally{Thread.interrupted();}
        try{
            io.check("INTERRUPTED-RETURN",()->{Thread.currentThread().interrupt();return "unfinished";});
            require(io.skip==2&&io.pass==0,"interrupted return not success");
        }finally{Thread.interrupted();}
        try{
            io.check("ASSERTION",()->{Thread.currentThread().interrupt();throw new AssertionError();});
            require(io.fail==1,"assertion not hidden by cancellation");
        }finally{Thread.interrupted();}
        SelfTest.Report bench=new SelfTest.Report();SelfTest.benchmarks(bench);
        require(bench.info==10&&bench.fail==0&&bench.pass==0,"benchmark info: "+bench.text());
        require(bench.text().contains("samples=2048")&&bench.text().contains("samples=32"),"sample counts");
        require(SelfTest.percentile(new long[]{1,2,3,4},50)==2&&SelfTest.percentile(new long[]{1,2,3,4},99)==4,"nearest rank");
        try{Thread.currentThread().interrupt();SelfTest.Report stopped=new SelfTest.Report();SelfTest.benchmarks(stopped);require(stopped.skip==10&&stopped.info==0,"benchmark cancellation");}finally{Thread.interrupted();}
        SelfTest.Report badBench=new SelfTest.Report();badBench.measure("BAD",()->SelfTest.benchmark(0,1,()->{throw new IOException("private");}));require(badBench.fail==1&&!badBench.json().contains("private"),"measurement failure");
        System.out.println("Self-test runner OK: offline suite, consent gate, simulated network pass/fail, structured report, scope, escaping, durations and cancellation");
        if(args.length==1&&args[0].equals("--json")){System.out.write(escaping.json().getBytes(java.nio.charset.StandardCharsets.UTF_8));System.out.write('\n');System.out.flush();}
    }
}
