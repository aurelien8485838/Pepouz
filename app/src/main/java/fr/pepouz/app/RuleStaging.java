package fr.pepouz.app;
import java.io.*;
/** One private staging file per refresh, no full-list byte array. */
final class RuleStaging implements AutoCloseable {
    private final File file;
    private boolean received,validated;
    RuleStaging(File directory)throws IOException{file=File.createTempFile("pepouz-rules-",".tmp",directory);}
    void receive(InputStream input)throws IOException{
        received=false;validated=false;
        try(InputStream in=input;OutputStream out=new FileOutputStream(file)){Net.copy(in,out,RuleParser.MAX_BYTES);}
        received=true;
    }
    RuleParser.Parsed parse()throws IOException{
        validated=false;
        if(!received)throw new IOException("Téléchargement incomplet");
        RuleParser.Parsed parsed=RuleParser.downloaded(new FileInputStream(file));validated=true;return parsed;
    }
    void copyTo(OutputStream out)throws IOException{
        if(!validated)throw new IOException("Liste non validée");
        try(InputStream in=new FileInputStream(file)){Net.copy(in,out,RuleParser.MAX_BYTES);}
    }
    @Override public void close(){file.delete();}
}
