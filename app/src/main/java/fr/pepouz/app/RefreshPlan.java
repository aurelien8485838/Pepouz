package fr.pepouz.app;

/** Stable JobScheduler identifiers and a small policy shared by automatic maintenance. */
final class RefreshPlan {
    static final int FILTER=11,APK=12,MANUAL=13,FILTER_NOW=14,SECURITY=15,GUARD=16;
    static final long FILTER_PERIOD_MS=6*3600000L,SECURITY_PERIOD_MS=FILTER_PERIOD_MS,APK_PERIOD_MS=24*3600000L,GUARD_PERIOD_MS=15*60*1000L;
    // Avoid a duplicate full download when the first-run and periodic jobs overlap.
    static final long COALESCE_MS=15*60*1000L;
    // Do not skip the last periodic opportunity before expiry, including overlap slack.
    static final long EXPIRY_MARGIN_MS=FILTER_PERIOD_MS+COALESCE_MS;
    private RefreshPlan() {}
    static boolean known(int job){return job==FILTER||job==APK||job==MANUAL||job==FILTER_NOW||job==SECURITY;}
    static boolean checksApp(int job){return job==APK||job==MANUAL;}
    /** One six-hour job for every signed list; the former Security job is only recognised to be removed.
     * Only overlap is suppressed; never suppress recovery of an absent/expired list.
     * Near-expiry checks are not suppressed even by a recent successful check. */
    static boolean checksSigned(int job){return job==FILTER||job==FILTER_NOW||job==MANUAL||job==SECURITY;}
    /** A legacy download timestamp cannot suppress the first authenticated check.
     * Only requested families with no confirmed check or a future timestamp are due here. */
    static boolean initialSignedDue(boolean security,long securityLast,boolean advertising,long advertisingLast,long now){
        return (security&&(securityLast<=0||securityLast>now))||
                (advertising&&(advertisingLast<=0||advertisingLast>now));
    }
    /** Catch up after a long shutdown without creating a job on every app launch. */
    static boolean startupSignedDue(boolean security,long securityLast,boolean advertising,long advertisingLast,long now){
        return initialSignedDue(security,securityLast,advertising,advertisingLast,now)||
                (security&&securityLast>0&&now>=securityLast&&now-securityLast>=SECURITY_PERIOD_MS)||
                (advertising&&advertisingLast>0&&now>=advertisingLast&&now-advertisingLast>=FILTER_PERIOD_MS);
    }
    /** A check receipt is display-only, and must match the currently authenticated generation. */
    static long confirmedCheck(long checked,long checkedSequence,long observedSequence,long now){
        return checked>0&&checked<=now&&observedSequence>0&&checkedSequence==observedSequence?checked:0;
    }
    static boolean startupLegacyDue(long lastSuccess,long now){
        return lastSuccess<=0||now<lastSuccess||now-lastSuccess>=FILTER_PERIOD_MS;
    }
    static boolean appDue(long lastSuccess,long now){return lastSuccess<=0||now<lastSuccess||now-lastSuccess>=APK_PERIOD_MS/2;}
    static boolean signedDue(boolean manual,long lastSuccess,long now,long expires){
        if(manual||lastSuccess<=0||now<lastSuccess||expires<=now||now<0)return true;
        return now-lastSuccess>=COALESCE_MS||expires-now<=EXPIRY_MARGIN_MS;
    }
    static boolean fetchFilters(int job,long lastSuccess,long now){
        if(job==MANUAL)return true;
        if(job!=FILTER&&job!=FILTER_NOW)return false;
        return lastSuccess<=0||now<lastSuccess||now-lastSuccess>=COALESCE_MS;
    }
}
