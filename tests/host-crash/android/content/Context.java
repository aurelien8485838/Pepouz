package android.content;
public class Context {
    public android.app.ActivityManager manager=new android.app.ActivityManager();
    public String pkg="fr.pepouz.app.experimental"; public int calls;
    public Context getApplicationContext(){return this;}
    public String getPackageName(){return pkg;}
    public <T> T getSystemService(Class<T> type){calls++; return type.cast(manager);}
}
