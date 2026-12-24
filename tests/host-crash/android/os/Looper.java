package android.os;
public class Looper {
    private static final Looper MAIN=new Looper(); public static boolean main;
    public static Looper myLooper(){return main?MAIN:null;}
    public static Looper getMainLooper(){return MAIN;}
}
