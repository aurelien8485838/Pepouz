package fr.pepouz.app;
import android.content.Context;
final class RefreshJob {
    static int calls;
    static boolean fail;
    static void schedule(Context c){calls++;if(fail)throw new IllegalStateException();}
}
