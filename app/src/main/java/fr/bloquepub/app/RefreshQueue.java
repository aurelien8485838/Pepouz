package fr.bloquepub.app;

import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Serial refresh executor; cancellation also releases queued tasks immediately. */
final class RefreshQueue extends ThreadPoolExecutor {
    RefreshQueue() { this(30_000L); }
    RefreshQueue(long idleMillis) {
        super(1,1,idleMillis,TimeUnit.MILLISECONDS,new LinkedBlockingQueue<>());
        // A JobService retained by Android must not retain an idle worker forever.
        // Pending work still starts a worker immediately, with serial execution.
        allowCoreThreadTimeOut(true);
    }
    void cancel(FutureTask<?> task) {
        if(task==null)return;
        try { task.cancel(true); }
        finally { remove(task); }
    }
}
