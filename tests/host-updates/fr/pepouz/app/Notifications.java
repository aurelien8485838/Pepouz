package fr.pepouz.app;
import android.content.Context;
final class Notifications {
    static int cleared,updated;
    static void clearUpdate(Context c){cleared++;}
    static void update(Context c){updated++;}
}
