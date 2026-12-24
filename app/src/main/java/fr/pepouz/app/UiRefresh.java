package fr.pepouz.app;
/** Foreground refresh cadence; no timer while the Activity is paused. */
final class UiRefresh {
    static long interval(boolean active,boolean transition){return transition?1000:active?2000:5000;}
}
