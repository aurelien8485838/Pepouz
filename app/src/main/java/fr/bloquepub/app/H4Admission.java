package fr.bloquepub.app;

/** Candidate admission policy only. No DNS I/O, no runtime activation. */
final class H4Admission {
    // Build-reviewed evidence only. Keep the candidate off until BOTH providers,
    // policy and Android routing are qualified; no remote or preference override.
    // 2026-12-17: public operator terms reviewed; CleanBrowsing written permission
    // dated 2026-12-16, attribution in About/Sources, throttling acknowledged.
    // See docs/codex/H4-ADMISSION-20261217.md. This is policy only.
    private static final boolean POLICY_QUALIFIED = true;
    // CI162, 48255205202, b0a20b9c: real binary POST on Android,
    // Cloudflare 5/5, CleanBrowsing 8/8. Transport and fixed demonstrations
    // only; policy, integrated VPN routing and release review remain separate.
    private static final boolean PRIMARY_ANDROID_QUALIFIED = true;
    private static final boolean BACKUP_ANDROID_QUALIFIED = true;
    // CI245, 48797751741: Quad9 DoT 10/10 including real failover and
    // positive independent block controls. Historical qualification only; not selected in France.
    private static final boolean QUAD9_ANDROID_QUALIFIED = true;
    // CI183 (48308621355, 629e316f): 44/44, real TUN UDP/TCP v4/v6,
    // protected/standard/protected transitions and lifecycle; injected failover
    // tested separately at resolver level. Physical qualification remains J3.
    private static final boolean ROUTING_QUALIFIED = true;
    // Physical protected/standard differential on the exact candidate remains outstanding.
    private static final boolean RELEASE_REVIEWED = false;
    static final boolean APPROVED_ROUTE = RELEASE_REVIEWED &&
        POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED;
    private H4Admission() {}
    static boolean routeEnabled(boolean debugRecipe) {
        return APPROVED_ROUTE || (debugRecipe && POLICY_QUALIFIED && PRIMARY_ANDROID_QUALIFIED && BACKUP_ANDROID_QUALIFIED && ROUTING_QUALIFIED);
    }
    static Resolver.Upstream tunnelUpstream(boolean securityRequested, boolean exceptionsPresent, boolean debugRecipe)
            throws java.io.IOException {
        if (!routeEnabled(debugRecipe) || !securityRequested) return Net.standardUpstream();
        if (exceptionsPresent) return q->{throw new java.io.IOException("Exceptions DNS incompatibles");};
        if (APPROVED_ROUTE) return tunnelUpstream(securityRequested,exceptionsPresent);
        // Debug recipe only: bypass the final release gate, not reviewed policy or provider qualification.
        return Net.protectiveUpstream(evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED),
            Net.DnsProfile.PROTECTIVE_CANDIDATE,Net::exchangeDns);
    }
    static Resolver.Upstream tunnelUpstream(boolean securityRequested, boolean exceptionsPresent)
            throws java.io.IOException {
        if (!APPROVED_ROUTE || !securityRequested) return Net.standardUpstream();
        // An approved route must not silently downgrade when exceptions change.
        if (exceptionsPresent) return q->{throw new java.io.IOException("Exceptions DNS incompatibles");};
        return Net.protectiveUpstream(evaluateV12(true,false,POLICY_QUALIFIED,PRIMARY_ANDROID_QUALIFIED,BACKUP_ANDROID_QUALIFIED,ROUTING_QUALIFIED));
    }
    enum Outcome {
        DISABLED_BY_CHOICE, EXCEPTIONS_INCOMPATIBLE, NOT_QUALIFIED,
        NO_QUALIFIED_ROUTE, ELIGIBLE_FOR_REVIEW
    }
    /** Global exception guard: a hidden upstream alias can be blocked before
     * local inspection. Never bypass an upstream refusal per domain. */
    static Outcome evaluate(boolean securityEnabled, boolean exceptionsPresent,
                            boolean policyQualified, boolean primaryQualified,
                            boolean independentBackupQualified) {
        if (!securityEnabled) return Outcome.DISABLED_BY_CHOICE;
        if (exceptionsPresent) return Outcome.EXCEPTIONS_INCOMPATIBLE;
        if (!policyQualified) return Outcome.NOT_QUALIFIED;
        if (!primaryQualified || !independentBackupQualified) return Outcome.NO_QUALIFIED_ROUTE;
        return Outcome.ELIGIBLE_FOR_REVIEW;
    }

    /** V1.2 corrected by PO: both independent secure providers are mandatory,
     * and routing must be qualified against silent unfiltered fallback.
     * Eligibility for review only, never runtime activation. */
    static Outcome evaluateV12(boolean securityEnabled, boolean exceptionsPresent,
                               boolean policyQualified, boolean primaryQualified,
                               boolean independentBackupQualified,
                               boolean failClosedRoutingQualified) {
        Outcome baseline = evaluate(securityEnabled, exceptionsPresent, policyQualified,
                                    primaryQualified, independentBackupQualified);
        if (baseline != Outcome.ELIGIBLE_FOR_REVIEW) return baseline;
        return failClosedRoutingQualified ? Outcome.ELIGIBLE_FOR_REVIEW : Outcome.NO_QUALIFIED_ROUTE;
    }
}
