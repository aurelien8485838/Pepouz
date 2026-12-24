package android.content;

import android.content.res.AssetManager;
import java.io.File;

/** Minimal host seam; never included in the application source set. */
public abstract class Context {
    public abstract File getFilesDir();
    public File getNoBackupFilesDir(){return getFilesDir();}
    public abstract File getCacheDir();
    public abstract AssetManager getAssets();
    public abstract SharedPreferences getSharedPreferences(String name,int mode);
}
