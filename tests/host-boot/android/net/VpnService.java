package android.net;
import android.content.*;
public final class VpnService {
    public static boolean authorized, fail;
    public static int checks;
    public static Intent prepare(Context c){checks++;if(fail)throw new IllegalStateException();return authorized?null:new Intent("permission");}
}
