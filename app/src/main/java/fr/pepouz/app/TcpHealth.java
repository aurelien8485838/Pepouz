package fr.pepouz.app;
/** Per-tunnel health. Failure is sticky until the next tunnel; no TCP bypass. */
public final class TcpHealth {
    public enum State { STARTING, READY, DEGRADED, STOPPED }
    private int ready; private State state=State.STARTING;
    public synchronized State state(){return state;}
    public synchronized boolean running(){return state==State.STARTING||state==State.READY;}
    public synchronized void ready(int family){
        if(!running())return;
        if(family!=4&&family!=6)throw new IllegalArgumentException("Family");
        ready|=family==4?1:2;if(ready==3)state=State.READY;
    }
    public synchronized boolean fail(){if(!running())return false;state=State.DEGRADED;return true;}
    public synchronized void stop(){state=State.STOPPED;}
}
