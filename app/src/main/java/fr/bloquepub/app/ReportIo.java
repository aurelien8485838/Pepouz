package fr.bloquepub.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** One explicitly requested export at a time; no persistent queue or Activity reference. */
final class ReportIo {
    interface Destination { OutputStream open() throws IOException; }
    interface Readback { InputStream open() throws IOException; }
    private final AtomicBoolean busy = new AtomicBoolean();
    boolean busy() { return busy.get(); }
    boolean export(String text, Destination destination, Consumer<Boolean> completion) {
        return exportBytes(text.getBytes(StandardCharsets.UTF_8),destination,completion);
    }
    boolean exportBytes(byte[] data, Destination destination, Consumer<Boolean> completion) {
        return exportBytes(data,destination,null,completion);
    }
    boolean exportBytes(byte[] data, Destination destination, Readback readback, Consumer<Boolean> completion) {
        if(data==null||data.length==0||data.length>AuditExport.MAX_BYTES)throw new IllegalArgumentException("Rapport absent ou trop volumineux");
        if (!busy.compareAndSet(false,true)) return false;
        try {
            // Freeze the explicitly submitted payload before asynchronous destination access.
            final byte[] snapshot = data.clone();
            new Thread(() -> {
                boolean ok = false;
                try {
                    try (OutputStream out = destination.open()) {
                        if (out == null) throw new IOException("Destination indisponible");
                        out.write(snapshot);
                    }
                    if(readback!=null){
                        try(InputStream in=readback.open()){
                            if(in==null)throw new IOException("Lecture de contrôle indisponible");
                            verify(in,snapshot);
                        }
                    }
                    ok = true;
                } catch (IOException | RuntimeException ignored) {
                    // Never include report contents or destination details in the error.
                } finally { busy.set(false); }
                completion.accept(ok);
            },"bp-report-export").start();
            return true;
        } catch (RuntimeException | Error e) { busy.set(false); throw e; }
    }
    // Bounded exact comparison; rejects empty, truncated, modified and oversized output.
    static void verify(InputStream in,byte[] expected)throws IOException {
        byte[] chunk=new byte[4096];
        int offset=0;
        while(offset<expected.length){
            int n=in.read(chunk,0,Math.min(chunk.length,expected.length-offset));
            if(n<=0)throw new IOException("Rapport incomplet");
            for(int i=0;i<n;i++)if(chunk[i]!=expected[offset+i])throw new IOException("Rapport altéré");
            offset+=n;
        }
        if(in.read()!=-1)throw new IOException("Rapport trop long");
    }
    /** Check the known AtomicFile paths after deletion, rather than reporting false success. */
    static void requireAbsent(File base) throws IOException {
        for (String suffix : new String[]{"", ".bak", ".new"})
            if (new File(base.getPath()+suffix).exists()) throw new IOException("Rapport local encore présent");
    }
}
