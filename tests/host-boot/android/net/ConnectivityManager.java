package android.net;
import java.util.*;
public final class ConnectivityManager {
    public final Map<Network,NetworkCapabilities> networks=new LinkedHashMap<>();
    public boolean fail;
    public Network[] getAllNetworks(){if(fail)throw new SecurityException();return networks.keySet().toArray(new Network[0]);}
    public NetworkCapabilities getNetworkCapabilities(Network n){return networks.get(n);}
}
