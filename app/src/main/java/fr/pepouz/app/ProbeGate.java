package fr.pepouz.app;

/** Main-thread state machine for an explicitly requested one-shot background probe. */
final class ProbeGate {
    enum Phase { IDLE, BASELINE, ARMED, WAITING, SAMPLING, DONE, CANCELLED }
    private int visible;
    private long generation;
    private Phase phase=Phase.IDLE;
    int visible(){return visible;}
    long generation(){return generation;}
    Phase phase(){return phase;}
    void start(){visible++;if(phase==Phase.WAITING||phase==Phase.SAMPLING)cancel();}
    boolean stop(){if(visible>0)visible--;if(visible!=0)return false;
        if(phase==Phase.BASELINE){cancel();return false;}
        if(phase==Phase.ARMED){phase=Phase.WAITING;return true;}return false;}
    long arm(){generation++;phase=visible>0?Phase.BASELINE:Phase.CANCELLED;return generation;}
    boolean baseline(long token){if(token!=generation||phase!=Phase.BASELINE||visible==0)return false;phase=Phase.ARMED;return true;}
    boolean sample(long token){if(token!=generation||phase!=Phase.WAITING||visible!=0)return false;phase=Phase.SAMPLING;return true;}
    boolean finish(long token){if(token!=generation||phase!=Phase.SAMPLING||visible!=0)return false;phase=Phase.DONE;return true;}
    void cancel(){generation++;phase=Phase.CANCELLED;}
}
