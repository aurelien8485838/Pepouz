package fr.bloquepub.app;
import java.io.*;
import java.nio.file.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class AuditReportIoTest {
    static int checks;
    static void ok(boolean b){if(!b)throw new AssertionError("Report IO "+(checks+1));checks++;}
    public static void main(String[] args)throws Exception{
        ReportIo io=new ReportIo();CountDownLatch entered=new CountDownLatch(1), release=new CountDownLatch(1), done=new CountDownLatch(1);
        Thread caller=Thread.currentThread();AtomicReference<Thread> worker=new AtomicReference<>();AtomicBoolean success=new AtomicBoolean();ByteArrayOutputStream data=new ByteArrayOutputStream();
        try {
            ok(io.export("Pépouze\n",()->{worker.set(Thread.currentThread());entered.countDown();try{if(!release.await(5,TimeUnit.SECONDS))throw new IOException();}catch(InterruptedException e){throw new InterruptedIOException();}return data;},v->{success.set(v);done.countDown();}));
            ok(entered.await(5,TimeUnit.SECONDS));ok(worker.get()!=caller);ok(io.busy());ok(!io.export("autre",()->{throw new AssertionError();},v->{throw new AssertionError();}));
        }finally{release.countDown();}
        ok(done.await(5,TimeUnit.SECONDS));ok(success.get());ok(!io.busy());ok(data.toString(java.nio.charset.StandardCharsets.UTF_8).equals("Pépouze\n"));
        for(ReportIo.Destination destination:new ReportIo.Destination[]{()->null,()->{throw new IOException();},()->{throw new SecurityException();},()->new ByteArrayOutputStream(){@Override public void close()throws IOException{throw new IOException();}},()->new OutputStream(){public void write(int n)throws IOException{throw new IOException();}}}){
            CountDownLatch failed=new CountDownLatch(1);AtomicBoolean outcome=new AtomicBoolean(true);ok(io.export("x",destination,v->{outcome.set(v);failed.countDown();}));ok(failed.await(5,TimeUnit.SECONDS));ok(!outcome.get());ok(!io.busy());
        }
        byte[] binary={0,1,-1,80,75};ByteArrayOutputStream target=new ByteArrayOutputStream();CountDownLatch written=new CountDownLatch(1);AtomicBoolean binaryOk=new AtomicBoolean();
        ok(io.exportBytes(binary,()->target,v->{binaryOk.set(v);written.countDown();}));ok(written.await(5,TimeUnit.SECONDS));ok(binaryOk.get());ok(java.util.Arrays.equals(binary,target.toByteArray()));
        // Providers may silently discard or alter bytes even when close succeeds.
        for(byte[] observed:new byte[][]{binary,new byte[0],new byte[]{0,1},new byte[]{0,1,0,80,75},new byte[]{0,1,-1,80,75,0}}){
            CountDownLatch verified=new CountDownLatch(1);
            AtomicBoolean outcome=new AtomicBoolean();
            ok(io.exportBytes(binary,ByteArrayOutputStream::new,()->new ByteArrayInputStream(observed),
                v->{outcome.set(v);verified.countDown();}));
            ok(verified.await(5,TimeUnit.SECONDS));
            ok(outcome.get()==java.util.Arrays.equals(binary,observed));ok(!io.busy());
        }
        try{io.exportBytes(new byte[0],ByteArrayOutputStream::new,v->{});throw new AssertionError();}
        catch(IllegalArgumentException expected){ok(!io.busy());}
        // A caller mutation after submission must not change the authorized export.
        byte[] mutable={1,2,3};ByteArrayOutputStream snapshot=new ByteArrayOutputStream();
        CountDownLatch opening=new CountDownLatch(1),proceed=new CountDownLatch(1),finished=new CountDownLatch(1);
        AtomicBoolean snapshotOk=new AtomicBoolean();
        try {
            ok(io.exportBytes(mutable,()->{opening.countDown();try{if(!proceed.await(5,TimeUnit.SECONDS))throw new IOException();}catch(InterruptedException e){throw new InterruptedIOException();}return snapshot;},v->{snapshotOk.set(v);finished.countDown();}));
            ok(opening.await(5,TimeUnit.SECONDS));mutable[0]=99;
        }finally{proceed.countDown();}
        ok(finished.await(5,TimeUnit.SECONDS));ok(snapshotOk.get());ok(java.util.Arrays.equals(snapshot.toByteArray(),new byte[]{1,2,3}));
        try{io.exportBytes(new byte[AuditExport.MAX_BYTES+1],()->target,v->{});throw new AssertionError();}catch(IllegalArgumentException expected){ok(!io.busy());}
        Path dir=Files.createTempDirectory("bp-report-test");try{File base=dir.resolve("report.txt").toFile();ReportIo.requireAbsent(base);ok(true);for(String suffix:new String[]{"", ".bak", ".new"}){Path p=Path.of(base.getPath()+suffix);Files.writeString(p,"test");try{ReportIo.requireAbsent(base);throw new AssertionError();}catch(IOException expected){ok(true);}Files.delete(p);ReportIo.requireAbsent(base);ok(true);}}finally{Files.delete(dir);}
        AppPermissionCheck.Summary permissionSummary=new AppPermissionCheck.Summary();
        permissionSummary.add(AppPermissionCheck.inspect(new String[]{"android.permission.CAMERA","private.permission.SECRET"},new int[]{2,2},2));
        permissionSummary.add(AppPermissionCheck.unknown());
        String permissionReport=permissionSummary.report(true);
        ByteArrayOutputStream permissionFile=new ByteArrayOutputStream();CountDownLatch permissionWritten=new CountDownLatch(1);AtomicBoolean permissionOk=new AtomicBoolean();
        ok(io.export(permissionReport,()->permissionFile,v->{permissionOk.set(v);permissionWritten.countDown();}));
        ok(permissionWritten.await(5,TimeUnit.SECONDS));ok(permissionOk.get());
        String actual=permissionFile.toString(java.nio.charset.StandardCharsets.UTF_8);
        ok(actual.equals(permissionReport));ok(actual.contains("Collecte partielle"));
        ok(!actual.contains("SECRET")&&!actual.contains("android.permission")&&!actual.contains("Caméra"));
        System.out.println("Audit report IO: "+checks+" assertions OK");
    }
}
