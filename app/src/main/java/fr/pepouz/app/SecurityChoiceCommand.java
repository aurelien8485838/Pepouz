package fr.pepouz.app;

/** Process-wide command state; no Activity or view is retained. */
final class SecurityChoiceCommand {
    enum Layer { SECURITY, ADVERTISING }
    enum State { IDLE, BUSY, FAILED }
    interface Change { void apply(boolean enabled) throws Exception; }
    interface Starter { void start(Runnable task); }
    /** The preference write was confirmed, but the runtime transition threw. */
    static final class ApplicationFailure extends java.io.IOException {
        final long publication;
        ApplicationFailure(long publication,Exception cause){
            super("Recorded choice application not confirmed",cause);
            this.publication=publication;
        }
    }
    static final class Failure {
        final boolean target;
        final long publication; // -1: preference write or command submission not confirmed.
        Failure(boolean target,Exception error){
            this.target=target;
            this.publication=error instanceof ApplicationFailure?((ApplicationFailure)error).publication:-1;
        }
        boolean saved(){return publication>=0;}
        boolean unresolved(boolean available,boolean requested,boolean configured,long completedPublication){
            return !saved()||!available||requested!=target||configured!=target||completedPublication<=publication;
        }
    }
    static final class Snapshot {
        final Layer busy;
        final Failure securityFailure, advertisingFailure;
        final boolean securityFailed, advertisingFailed;
        Snapshot(Layer busy,Failure securityFailure,Failure advertisingFailure){
            this.busy=busy;this.securityFailure=securityFailure;this.advertisingFailure=advertisingFailure;
            this.securityFailed=securityFailure!=null;this.advertisingFailed=advertisingFailure!=null;
        }
        Failure failure(Layer layer){return layer==Layer.SECURITY?securityFailure:advertisingFailure;}
        State state(Layer layer){
            if(busy==layer)return State.BUSY;
            return (layer==Layer.SECURITY?securityFailed:advertisingFailed)?State.FAILED:State.IDLE;
        }
    }
    private volatile Snapshot snapshot=new Snapshot(null,null,null);
    Snapshot snapshot(){return snapshot;}
    /** Clear only the same observed failure after a newer complete publication attests its
     * confirmed choice. A stale UI observation cannot overwrite a subsequent command. */
    synchronized Snapshot reconcile(Snapshot observed,boolean available,boolean securityRequested,boolean securityConfigured,
                                    boolean advertisingRequested,boolean advertisingConfigured,long completedPublication){
        if(snapshot!=observed||observed.busy!=null)return snapshot;
        Failure security=observed.securityFailure, advertising=observed.advertisingFailure;
        if(security!=null&&!security.unresolved(available,securityRequested,securityConfigured,completedPublication))security=null;
        if(advertising!=null&&!advertising.unresolved(available,advertisingRequested,advertisingConfigured,completedPublication))advertising=null;
        if(security!=observed.securityFailure||advertising!=observed.advertisingFailure)
            snapshot=new Snapshot(null,security,advertising);
        return snapshot;
    }
    synchronized boolean submit(Layer layer,boolean enabled,Change change,Starter starter){
        java.util.Objects.requireNonNull(layer);
        Snapshot before=snapshot;
        if(before.busy!=null)return false;
        snapshot=new Snapshot(layer,before.securityFailure,before.advertisingFailure);
        try {
            starter.start(()->{
                // Default to unconfirmed if an unchecked Error escapes the worker.
                Failure failure=new Failure(enabled,null);
                try { change.apply(enabled); failure=null; }
                catch(InterruptedException e){Thread.currentThread().interrupt();}
                catch(Exception error){failure=new Failure(enabled,error);}
                finally { finish(layer,failure); }
            });
        } catch(RuntimeException e){finish(layer,new Failure(enabled,e));return false;}
        return true;
    }
    private synchronized void finish(Layer layer,Failure failure){
        Snapshot before=snapshot;
        snapshot=new Snapshot(null,layer==Layer.SECURITY?failure:before.securityFailure,
                layer==Layer.ADVERTISING?failure:before.advertisingFailure);
    }
}
