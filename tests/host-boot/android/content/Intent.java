package android.content;
public final class Intent {
    public static final String ACTION_BOOT_COMPLETED="android.intent.action.BOOT_COMPLETED";
    public static final String ACTION_MY_PACKAGE_REPLACED="android.intent.action.MY_PACKAGE_REPLACED";
    private String action;
    public final Class<?> component;
    public Intent(String action){this.action=action;component=null;}
    public Intent(Context context,Class<?> component){this.component=component;}
    public Intent setAction(String action){this.action=action;return this;}
    public String getAction(){return action;}
}
