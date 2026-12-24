package fr.pepouz.app;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Publishes only confirmed selections to readers in the application process. */
final class AppExclusionStore {
    /** Writer must leave the previous durable value untouched on failure. */
    interface Writer { boolean write(Set<String> value); }
    private volatile Set<String> confirmed;
    AppExclusionStore(Set<String> initial){confirmed=copy(initial);}
    private static Set<String> copy(Set<String> value){return Collections.unmodifiableSet(new HashSet<>(value));}
    Set<String> current(){return confirmed;}
    synchronized boolean save(Set<String> expected,Set<String> value,Writer writer){
        Set<String> previous=confirmed;
        if(!previous.equals(expected))return false;
        Set<String> next=copy(value);
        try{
            if(writer.write(next)){confirmed=next;return true;}
        }catch(RuntimeException ignored){}
        return false;
    }
}
