package android.net;
// Exact encoded URI semantics for this test; not Android's Binder/permission system.
public final class Uri {
    private final String raw;
    private Uri(String raw){this.raw=raw;}
    public static Uri parse(String s){return new Uri(s);}
    public String getEncodedPath(){return java.net.URI.create(raw).getRawPath();}
    public String toString(){return raw;}
    @Override public boolean equals(Object other){return other instanceof Uri && raw.equals(((Uri)other).raw);}
    @Override public int hashCode(){return raw.hashCode();}
}
