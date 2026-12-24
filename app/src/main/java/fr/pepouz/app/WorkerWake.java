package fr.pepouz.app;
import java.util.function.BooleanSupplier;
/** Condition check and notification share a monitor, avoiding missed queue wakes. */
final class WorkerWake {
    synchronized void signal(){notifyAll();}
    synchronized void await(BooleanSupplier pending,long millis)throws InterruptedException{
        if(!pending.getAsBoolean())wait(millis);
    }
}
