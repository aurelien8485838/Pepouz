package android.net;
/** Host-only: one transport and the owner visible to this application. */
public final class NetworkCapabilities {
    public static final int TRANSPORT_WIFI=1,TRANSPORT_VPN=4;
    private final int transport,owner;
    public NetworkCapabilities(int transport,int owner){this.transport=transport;this.owner=owner;}
    public boolean hasTransport(int wanted){return transport==wanted;}
    public int getOwnerUid(){return owner;}
}
