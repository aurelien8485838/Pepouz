package fr.pepouz.app;

/** Presentation only: never starts, stops or changes the VPN. */
enum HomeUiState {
    ACTIVE, PAUSED, STARTING, RECONNECTING, DEGRADED, DNS_OUTAGE, DNS_OUTAGE_UDP_ONLY, INCIDENT, TRANSITION;

    static HomeUiState resolve(boolean active, boolean recovering, TcpHealth.State tcp, boolean hasError, boolean dnsOutage) {
        if (recovering) return RECONNECTING;
        if (!active) return hasError ? INCIDENT : PAUSED;
        if (dnsOutage) return tcp==TcpHealth.State.DEGRADED ? DNS_OUTAGE_UDP_ONLY : DNS_OUTAGE;
        switch (tcp) {
            case READY: return ACTIVE;
            case STARTING: return STARTING;
            case DEGRADED: return DEGRADED;
            default: return TRANSITION;
        }
    }

    // Branding V2.8 visual correspondence only. Preserve resolver and warning predicate.
    // UNKNOWN is a reserved drawable, not a new engine state.
    enum Tone { ACTIVE, WARNING, ERROR, INFO, PAUSED }

    Tone tone() {
        switch (this) {
            case ACTIVE: return Tone.ACTIVE;
            case DEGRADED:
            case DNS_OUTAGE:
            case DNS_OUTAGE_UDP_ONLY: return Tone.WARNING;
            case INCIDENT: return Tone.ERROR;
            case STARTING:
            case RECONNECTING:
            case TRANSITION: return Tone.INFO;
            case PAUSED: return Tone.PAUSED;
            default: throw new AssertionError(this);
        }
    }

    /** The tunnel being READY is necessary but not sufficient for an affirmative summary. */
    enum Coverage { UNCONFIRMED, BOTH, WEAKENED, PARTIAL, NONE }
    /** Both layers work, but only the backup service has been looking for threats for a while. */
    Coverage coverage(boolean settled, boolean loaded, boolean advertising, boolean security, boolean weakened) {
        Coverage plain=coverage(settled,loaded,advertising,security);
        return plain==Coverage.BOTH&&weakened?Coverage.WEAKENED:plain;
    }
    Coverage coverage(boolean settled, boolean loaded, boolean advertising, boolean security) {
        if(!full()||!settled||!loaded)return Coverage.UNCONFIRMED;
        if(advertising&&security)return Coverage.BOTH;
        if(advertising||security)return Coverage.PARTIAL;
        return Coverage.NONE;
    }
    /** A configured experimental route is not admitted security coverage.
     * In production the security layer is the protective DNS alone: the local list only adds a few recent names to it,
     * and must never hide that the DNS protection is missing. */
    static boolean securityCoverage(boolean local,boolean approvedRoute,boolean observedProtectiveRoute) {
        return approvedRoute?observedProtectiveRoute:local;
    }
    Tone displayTone(Coverage coverage) {
        if(!full())return tone();
        switch(coverage){
            case BOTH:return Tone.ACTIVE;
            case WEAKENED:
            case PARTIAL:return Tone.WARNING;
            case NONE:return Tone.ERROR;
            default:return Tone.INFO;
        }
    }

    boolean full() { return this == ACTIVE; }
    boolean warning() { return this == DNS_OUTAGE || this == DNS_OUTAGE_UDP_ONLY || this == DEGRADED || this == INCIDENT; }
}
