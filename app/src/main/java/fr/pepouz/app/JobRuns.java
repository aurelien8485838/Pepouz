package fr.pepouz.app;

import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.Map;

/** Executions of the background jobs, oldest first for each number. When Android replaces a job, the new execution can
 * start before the order to stop the old one arrives, with the same number: that order belongs to the oldest. */
final class JobRuns<T> {
    private final Map<Integer,ArrayDeque<T>> runs=new HashMap<>();
    void started(int id,T run){runs.computeIfAbsent(id,k->new ArrayDeque<>()).addLast(run);}
    /** Forgets this execution. True when it was the most recent one with this number: only that one speaks to the user. */
    boolean ended(int id,T run){
        ArrayDeque<T> same=runs.get(id);if(same==null)return false;
        boolean latest=same.peekLast()==run;same.remove(run);if(same.isEmpty())runs.remove(id);return latest;
    }
    /** The execution an order to stop refers to; it stays known until it really ends. Null when nothing runs. */
    T oldest(int id){ArrayDeque<T> same=runs.get(id);return same==null?null:same.peekFirst();}
    /** A newer execution with the same number has already started. */
    boolean replaced(int id){ArrayDeque<T> same=runs.get(id);return same!=null&&same.size()>1;}
    java.util.List<T> clear(){
        java.util.List<T> all=new java.util.ArrayList<>();for(ArrayDeque<T> same:runs.values())all.addAll(same);runs.clear();return all;
    }
}
