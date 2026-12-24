package fr.pepouz.app;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** A complete selection is published by a single same-directory atomic rename. */
final class AppExclusionFile {
    private static final int MAGIC=0x50455831, MAGIC_V2=0x50455832, MAX=10000, MAX_BYTES=4*1024*1024;
    interface Publisher { void publish(Path from, Path to) throws IOException; }
    private final Path path;
    private final Publisher publisher;
    AppExclusionFile(Path path){this(path,(from,to)->Files.move(from,to,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING));}
    AppExclusionFile(Path path,Publisher publisher){this.path=path;this.publisher=publisher;}
    private static byte[] digest(byte[] bytes) {
        try{return MessageDigest.getInstance("SHA-256").digest(bytes);}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    Set<String> read(Set<String> legacy){
        try(DataInputStream in=new DataInputStream(new BufferedInputStream(Files.newInputStream(path)))){
            int magic=in.readInt();
            if(magic==MAGIC)return entries(in);
            if(magic!=MAGIC_V2)throw new IOException("format");
            int length=in.readInt();if(length<4||length>MAX_BYTES)throw new IOException("length");
            byte[] body=new byte[length], hash=new byte[32];in.readFully(body);in.readFully(hash);
            if(in.read()!=-1||!MessageDigest.isEqual(hash,digest(body)))throw new IOException("integrity");
            return entries(new DataInputStream(new ByteArrayInputStream(body)));
        }catch(NoSuchFileException e){return new HashSet<>(legacy);}
        catch(IOException|RuntimeException e){return Collections.emptySet();}
    }
    private static Set<String> entries(DataInputStream in)throws IOException{
        int count=in.readInt();if(count<0||count>MAX)throw new IOException("count");
        Set<String> result=new HashSet<>();int bytes=4;
        for(int i=0;i<count;i++){String value=in.readUTF();bytes+=2+3*value.length();if(bytes>MAX_BYTES||value.isEmpty()||!result.add(value))throw new IOException("entry");}
        if(in.read()!=-1)throw new IOException("trailing bytes");return result;
    }
    boolean write(Set<String> value){
        Path temp=null;
        try{
            if(value.size()>MAX)return false;
            ByteArrayOutputStream buffer=new ByteArrayOutputStream();
            DataOutputStream body=new DataOutputStream(buffer);body.writeInt(value.size());
            for(String entry:new TreeSet<>(value)){if(entry.isEmpty()||buffer.size()+2L+3L*entry.length()>MAX_BYTES)throw new IOException("entry");body.writeUTF(entry);}
            byte[] bytes=buffer.toByteArray();
            temp=Files.createTempFile(path.getParent(),tempPrefix(),".tmp");
            try(FileOutputStream file=new FileOutputStream(temp.toFile()); DataOutputStream out=new DataOutputStream(new BufferedOutputStream(file))){
                out.writeInt(MAGIC_V2);out.writeInt(bytes.length);out.write(bytes);out.write(digest(bytes));
                out.flush();file.getFD().sync();
            }
            publisher.publish(temp,path);
            return true;
        }catch(IOException|RuntimeException e){return false;}
        finally{if(temp!=null)try{Files.deleteIfExists(temp);}catch(IOException|RuntimeException ignored){}}
    }
    private String tempPrefix(){return "pepouz-"+path.getFileName()+"-";}
    /** Only at initialization, before any writer is allowed to start. */
    void cleanTemps(){
        try(DirectoryStream<Path> paths=Files.newDirectoryStream(path.getParent(),tempPrefix()+"*.tmp")){
            for(Path p:paths)try{Files.deleteIfExists(p);}catch(IOException|RuntimeException ignored){}
        }catch(IOException|RuntimeException ignored){}
    }
}
