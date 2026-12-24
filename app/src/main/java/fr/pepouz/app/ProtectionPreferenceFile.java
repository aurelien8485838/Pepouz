package fr.pepouz.app;

import java.nio.file.Path;
import java.util.Collections;
import java.util.Set;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Private, bounded, integrity-checked single-value storage. Separate file per choice. */
final class ProtectionPreferenceFile {
    private final AppExclusionFile file;
    ProtectionPreferenceFile(Path path){this(new AppExclusionFile(path));}
    ProtectionPreferenceFile(AppExclusionFile file){this.file=file;}
    String read(String legacy,String safe){
        Set<String> values=file.read(Collections.singleton("v:"+legacy));
        if(values.size()!=1)return decodeChunks(values,safe);
        String value=values.iterator().next();
        if(value.startsWith("v:"))return value.substring(2);
        if(!value.startsWith("b:"))return safe;
        try{return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(Base64.getDecoder().decode(value.substring(2)))).toString();}
        catch(IllegalArgumentException|java.nio.charset.CharacterCodingException invalid){return safe;}
    }
    private static String decodeChunks(Set<String> values,String safe){
        if(values.isEmpty()||values.size()>16)return safe;
        StringBuilder encoded=new StringBuilder();
        String[] parts=new String[values.size()];
        for(String part:values){
            if(part.length()<4||part.charAt(0)!='c'||part.charAt(3)!=':')return safe;
            int index;try{index=Integer.parseInt(part.substring(1,3));}catch(NumberFormatException e){return safe;}
            if(index<0||index>=parts.length||parts[index]!=null)return safe;
            parts[index]=part.substring(4);
        }
        for(String part:parts){if(part==null)return safe;encoded.append(part);}
        try{return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(Base64.getDecoder().decode(encoded.toString()))).toString();}
        catch(IllegalArgumentException|java.nio.charset.CharacterCodingException invalid){return safe;}
    }
    boolean write(String value){
        if(value.length()>32768)return false;
        String encoded=Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
        if(encoded.length()<=16000)return file.write(Collections.singleton("b:"+encoded));
        Set<String> chunks=new java.util.HashSet<>();
        for(int start=0,i=0;start<encoded.length();start+=16000,i++)chunks.add(String.format(java.util.Locale.ROOT,"c%02d:",i)+encoded.substring(start,Math.min(start+16000,encoded.length())));
        return file.write(chunks);
    }
    boolean writeMigrating(String previous,String next,java.util.function.BooleanSupplier retire){
        // Preserve the confirmed previous value before retiring the legacy fallback.
        if(!write(previous))return false;
        if(!retire.getAsBoolean())return false;
        return write(next);
    }
}
