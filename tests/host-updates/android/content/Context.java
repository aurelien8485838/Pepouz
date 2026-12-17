package android.content;
import android.content.pm.PackageManager;
import android.net.Uri;
import java.io.File;
public class Context {
    public final File files;
    public final PackageManager pm;
    public String pkg;
    public boolean failRevoke;
    public int revocations;
    public int applicationContextRequests;
    public Context(File files, String pkg, PackageManager pm){this.files=files;this.pkg=pkg;this.pm=pm;}
    public Context getApplicationContext(){applicationContextRequests++;return this;}
    public File getFilesDir(){return files;}
    public String getPackageName(){return pkg;}
    public PackageManager getPackageManager(){return pm;}
    public void revokeUriPermission(Uri uri,int flags){revocations++;if(failRevoke)throw new SecurityException("simulated");}
}
