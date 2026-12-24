package android.content;

/** Host-only test double API, not an Android persistence implementation. */
public interface SharedPreferences {
    String getString(String key,String fallback);
    default long getLong(String key,long fallback){throw new AssertionError("Unexpected long preference read");}
    boolean getBoolean(String key,boolean fallback);
    default boolean contains(String key){throw new AssertionError("Unexpected contains");}
    Editor edit();
    interface Editor {
        Editor putString(String key,String value);
        Editor putBoolean(String key,boolean value);
        Editor putLong(String key,long value);
        Editor remove(String key);
        boolean commit();
        void apply();
    }
}
