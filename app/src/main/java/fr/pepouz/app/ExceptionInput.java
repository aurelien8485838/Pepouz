package fr.pepouz.app;

/** Bounds only new UI edits; existing saved exceptions are never silently removed. */
final class ExceptionInput {
    /** Process-local edit identity. A successful older rebuild cannot acknowledge a newer edit.
     * Callers serialize preference snapshots/saves on this same monitor; no I/O in status reads. */
    static final class Revision {
        private Object current=new Object(), applied=current;
        synchronized Object saved(){current=new Object();return current;}
        synchronized Object current(){return current;}
        synchronized boolean isCurrent(Object expected){return current==expected;}
        synchronized void published(Object expected){if(current==expected)applied=expected;}
        synchronized boolean pending(){return current!=applied;}
    }
    /** Non-configuration state only: immutable strings, no Activity/View or persistent storage. */
    static final class EditorState {
        final String original,raw,input,search;
        final Object revision;
        final boolean legacy;
        EditorState(String original,Object revision,String raw,String input,String search,boolean legacy){
            this.original=original;this.revision=revision;this.raw=raw;this.input=input;this.search=search;this.legacy=legacy;
        }
        boolean matches(String saved,Object current){return revision==current&&original.equals(saved);}
    }
    /** Android may retain this carrier; consumption releases the private snapshot. */
    static final class EditorTransfer {
        private EditorState state;
        EditorTransfer(EditorState state){this.state=state;}
        EditorState take(){EditorState result=state;state=null;return result;}
    }
    static final int MAX_CHARS=32768, MAX_DOMAINS=1024;
    enum Result { OK, TOO_LARGE, INVALID }
    static boolean acceptsEdit(int existing,int replaced,int inserted){
        long length=(long)existing-replaced+inserted;
        return length<=MAX_CHARS || length<existing;
    }
    /** Local draft: never publishes or silently drops historical tokens. */
    static final class Draft {
        final java.util.ArrayList<String> entries=new java.util.ArrayList<>();
        private final String original;
        private boolean changed;
        static boolean listEligible(String raw){
            if(raw.length()>MAX_CHARS)return false;
            int count=0;
            for(String token:raw.split("[\\s,;]+"))if(!token.isEmpty()&&++count>MAX_DOMAINS)return false;
            return true;
        }
        Draft(String raw){
            original=raw;
            for(String token:raw.split("[\\s,;]+"))if(!token.isEmpty())entries.add(token);
        }
        String raw(){return changed?String.join("\n",entries):original;}
        enum Add { OK, INVALID, DUPLICATE, TOO_LARGE }
        Add add(String input){
            String normalized=RuleParser.domain(input);
            if(normalized==null)return Add.INVALID;
            for(String entry:entries)if(normalized.equals(RuleParser.domain(entry)))return Add.DUPLICATE;
            if(entries.size()>=MAX_DOMAINS)return Add.TOO_LARGE;
            long length=normalized.length();
            for(String entry:entries)length+=entry.length()+1L;
            if(length>MAX_CHARS)return Add.TOO_LARGE;
            entries.add(normalized);changed=true;return Add.OK;
        }
        /** Display-only search; retain original indices, including historical duplicates. */
        java.util.ArrayList<Integer> matchingIndices(String query){
            String needle=query.trim().toLowerCase(java.util.Locale.ROOT);
            java.util.ArrayList<Integer> result=new java.util.ArrayList<>();
            for(int i=0;i<entries.size();i++)if(entries.get(i).toLowerCase(java.util.Locale.ROOT).contains(needle))result.add(i);
            return result;
        }
        void remove(int index){entries.remove(index);changed=true;}
    }
    static Result validate(String raw){
        if(raw.length()>MAX_CHARS)return Result.TOO_LARGE;
        int count=0;
        for(String token:raw.split("[\\s,;]+")){
            if(token.isEmpty())continue;
            if(++count>MAX_DOMAINS)return Result.TOO_LARGE;
            if(RuleParser.domain(token)==null)return Result.INVALID;
        }
        return Result.OK;
    }
}
