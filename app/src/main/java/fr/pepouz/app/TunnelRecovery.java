package fr.pepouz.app;

/** Main-looper confined retry budget. A successful establish alone does not reset it. */
final class TunnelRecovery {
    private int attempts;
    long nextDelay(boolean forbidden){
        if(forbidden||attempts>=2)return 0;
        return 1000L*++attempts;
    }
    void reset(){attempts=0;}
}
