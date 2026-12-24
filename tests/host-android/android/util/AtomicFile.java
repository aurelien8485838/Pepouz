package android.util;

import java.io.*;
import java.nio.file.*;

/** Host-only test double: staged file writes, not a model of Android crash durability. */
public final class AtomicFile {
    private final File base,staged;
    public AtomicFile(File base){this.base=base;this.staged=new File(base.getPath()+".test-new");}
    public FileInputStream openRead()throws IOException{return new FileInputStream(base);}
    public FileOutputStream startWrite()throws IOException{return new FileOutputStream(staged);}
    public void finishWrite(FileOutputStream stream){
        try{stream.close();Files.move(staged.toPath(),base.toPath(),StandardCopyOption.REPLACE_EXISTING);}
        catch(IOException e){throw new UncheckedIOException(e);}
    }
    public void failWrite(FileOutputStream stream){
        try{stream.close();Files.deleteIfExists(staged.toPath());}catch(IOException e){throw new UncheckedIOException(e);}
    }
}
