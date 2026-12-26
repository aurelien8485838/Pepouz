package fr.pepouz.app;

import java.io.IOException;
import java.util.*;

/** Experimental generation gate for the future DNS integration. No Android I/O.
 * All baseline/exception changes must use this gate before building new rules. */
final class SecurityRulePublication {
    enum Protection {
        NOT_CONFIGURED, BASE_ONLY, ACTIVE, EXPIRED, CLOCK_INVALID, DISABLED, UNAVAILABLE;
        String description() {
            switch(this) {
                case ACTIVE: return "Active (liste authentifiée)";
                case EXPIRED: return "Indisponible : liste expirée";
                case CLOCK_INVALID: return "Indisponible : horloge incohérente";
                case DISABLED: return "Désactivée";
                case NOT_CONFIGURED: return "Non configurée : aucune source approuvée";
                case UNAVAILABLE: return "Indisponible : liste fraîche authentifiée non attestée";
                default: return "Inactive : liste spécialisée non appliquée";
            }
        }
        /** Short, human-facing summary; technical report wording remains in description(). */
        String homeDescription() {
            switch(this) {
                case ACTIVE: return "Liste de sécurité vérifiée : filtrage actif.";
                case EXPIRED: return "Indisponible : la liste de sécurité est expirée.";
                case CLOCK_INVALID: return "Indisponible : vérifiez la date et l’heure du téléphone.";
                case DISABLED: return "Désactivé.";
                case NOT_CONFIGURED: return "Non activé : aucune liste de sécurité approuvée.";
                case UNAVAILABLE: return "Indisponible : aucune liste de sécurité récente et vérifiée.";
                default: return "Inactif : aucune liste de sécurité appliquée.";
            }
        }
    }
    enum AdvertisingProtection {
        LEGACY, ACTIVE, EXPIRED, CLOCK_INVALID, DISABLED, UNAVAILABLE;
        String description(){
            switch(this){
                case LEGACY:return "activé";
                case ACTIVE:return "actif (liste authentifiée)";
                case EXPIRED:return "indisponible : liste expirée";
                case CLOCK_INVALID:return "indisponible : horloge incohérente";
                case DISABLED:return "désactivé";
                default:return "indisponible : aucune liste authentifiée fraîche";
            }
        }
    }
    static final class State implements DnsPolicy.RuleView {
        final FilterIndex index;
        final Object generation = new Object();
        final SecurityFeedManifest manifest;
        final Protection protection;
        final SecurityFeedManifest advertisingManifest;
        final AdvertisingProtection advertisingProtection;
        final boolean loaded, downloaded, advertisingEnabled;
        private State(FilterIndex index, SecurityFeedManifest manifest, Protection protection, boolean loaded, boolean downloaded, boolean advertisingEnabled) {
            this(index,manifest,protection,loaded,downloaded,advertisingEnabled,null,
                    advertisingEnabled?AdvertisingProtection.LEGACY:AdvertisingProtection.DISABLED);
        }
        private State(FilterIndex index,SecurityFeedManifest manifest,Protection protection,boolean loaded,boolean downloaded,
                      boolean advertisingEnabled,SecurityFeedManifest advertisingManifest,AdvertisingProtection advertisingProtection){
            this.advertisingEnabled=advertisingEnabled;
            this.advertisingManifest=advertisingManifest;this.advertisingProtection=advertisingProtection;
            this.index = index; this.manifest = manifest; this.protection = protection;
            this.loaded = loaded; this.downloaded = downloaded;
        }
        static State plain(FilterIndex index, boolean loaded, boolean downloaded) {
            return new State(index,null,Protection.NOT_CONFIGURED,loaded,downloaded,true);
        }
        boolean advertisingActive(){return loaded&&advertisingEnabled&&(advertisingProtection==AdvertisingProtection.LEGACY||advertisingProtection==AdvertisingProtection.ACTIVE);}
        String protectionText(){return protection.description();}
        /** A published index does not establish that the VPN is actually filtering traffic. */
        String homeProtectionText(boolean tunnelReady){
            if(protection==Protection.ACTIVE&&!tunnelReady)
                return "Liste de sécurité vérifiée. Protection non confirmée : filtrage arrêté ou limité.";
            return protection.homeDescription();
        }
        public Object generation(){return generation;}
        public FilterIndex.Decision decision(String name){return index.decision(name);}

    }
    // The generation identity does not retain large rule sets or the previous index.
    static final class Generation {
        private Generation() {}
    }
    /** Temporary immutable inputs bound to a pending or installed baseline generation. */
    static final class Inputs {
        private final Generation generation;
        final Set<String> deny, allow, originalDeny, securityAllow;
        private final int originalExactCount;
        final boolean downloaded, advertisingEnabled;
        private final FilterIndex baseline;
        final SecurityFeedManifest advertisingManifest;
        final AdvertisingProtection advertisingProtection;
        private Inputs(Generation generation, Set<String> deny, Set<String> allow, Set<String> securityAllow, boolean downloaded, boolean advertisingEnabled,
                       SecurityFeedManifest advertisingManifest,boolean signedAdvertising,Set<String> exact) throws IOException {
            this.advertisingManifest=advertisingManifest;
            this.advertisingProtection=!advertisingEnabled?AdvertisingProtection.DISABLED:!signedAdvertising?AdvertisingProtection.LEGACY:
                    advertisingManifest!=null?AdvertisingProtection.ACTIVE:AdvertisingProtection.UNAVAILABLE;
            this.advertisingEnabled=advertisingEnabled;
            this.generation = generation; this.originalDeny=deny; this.deny = advertisingEnabled?deny:Collections.emptySet(); this.allow = allow; this.securityAllow=securityAllow; this.downloaded = downloaded;
            // Signed exact rules are re-read from the authenticated store on replacement.
            // Retain only the pre-compaction count for capacity checks; the packed index
            // is sufficient for decisions. No duplicate String/HashSet graph stays live.
            this.originalExactCount=exact.size();
            this.baseline=FilterIndex.withExactAdvertising(this.deny,allow,advertisingEnabled?exact:Collections.emptySet());
        }
        int originalExactCount(){return originalExactCount;}
        FilterIndex protectedIndex(Set<String> security)throws IOException {
            SecurityDomainFeed.validateCapacity(originalDeny,allow,security,securityAllow,originalExactCount());
            return FilterIndex.withSecurity(baseline,security,securityAllow);
        }
    }
    private final SecurityFeedCoordinator.Trust trust,advertisingTrust;
    private final java.util.function.LongSupplier signedClock;
    private SecurityFeedManifest accepted,acceptedAdvertising;
    private Generation generation = new Generation();
    private Generation lastInstalledGeneration;
    private boolean ready;
    private State baseline = new State(new FilterIndex(Collections.emptySet(), Collections.emptySet()), null,Protection.BASE_ONLY,false,false,true);
    private volatile State state = baseline;
    private long observedTime = -1;

    SecurityRulePublication(String source, String endpoint, java.security.PublicKey key) throws IOException {
        this(source,endpoint,key,null,null);
    }
    /** Signed-only advertising is an explicit local configuration, never a feed option. */
    SecurityRulePublication(String source,String endpoint,java.security.PublicKey key,SecurityFeedCoordinator.Trust advertisingTrust,
                            java.util.function.LongSupplier signedClock)throws IOException {
        this.trust=source==null&&endpoint==null&&key==null&&advertisingTrust!=null?null:new SecurityFeedCoordinator.Trust(source,endpoint,key);
        if(advertisingTrust!=null&&advertisingTrust.family!=SecurityFeedManifest.Family.ADVERTISING)
            throw new IOException("Wrong advertising trust family");
        this.advertisingTrust=advertisingTrust;
        this.signedClock=advertisingTrust==null?null:Objects.requireNonNull(signedClock);
        if(advertisingTrust!=null){
            baseline=new State(baseline.index,null,Protection.BASE_ONLY,false,false,true,null,AdvertisingProtection.UNAVAILABLE);
            state=baseline;
        }
    }

    private volatile ScopedAdvertisingFeed.Parsed reinforced;
    /** Rules shipped with the application, added to the signed advertising list only when the user asks for them. Null: none. */
    void reinforce(ScopedAdvertisingFeed.Parsed rules){reinforced=rules;}
    ScopedAdvertisingFeed.Parsed reinforced(){return reinforced;}
    private static Set<String> with(Set<String> signed,Set<String> added){
        if(added.isEmpty())return signed;
        Set<String> all=new HashSet<>(signed);all.addAll(added);return all;
    }

    void requireTrust(SecurityFeedCoordinator.Trust candidate) throws IOException {
        if (trust==null||!trust.matches(candidate)) throw new IOException("Untrusted security publication");
    }

    /** Raw snapshot for host diagnostics only; decisions must use current(now). */
    State current() { return state; }

    /** Expire to the exact baseline; do not automatically restore a removed list after a clock rollback. */
    synchronized State current(java.util.function.LongSupplier clock) { return current(clock.getAsLong()); }
    synchronized State current(long now) {
        // Android moves its clock back a little whenever the network corrects it. That is no reason to lose the filters:
        // only a date for which these lists could not have been admitted (30 days for advertising, 7 for security) removes them.
        if (now < 0 || now < observedTime && beforeAdmission(now)) { observedTime = Math.max(now, -1); dropExpired(true,now); return state; }
        observedTime = now;
        dropExpired(false,now);
        return state;
    }

    // A fresh token on every transition avoids an A -> B -> A generation reuse.
    // Remove both expired layers in one visible publication, sharing surviving packed arrays.
    private boolean beforeAdmission(long now){
        SecurityFeedManifest security=state.manifest,advertising=state.advertisingManifest;
        return security!=null&&security.expires()-now>SecurityFeedManifest.MAX_REMAINING_MS
                ||advertising!=null&&advertising.expires()-now>SecurityFeedManifest.ADS_MAX_REMAINING_MS;
    }
    private void dropExpired(boolean clockInvalid,long now){
        State old=state;
        boolean security=old.manifest!=null&&(clockInvalid||old.manifest.expires()<=now);
        boolean advertising=old.advertisingManifest!=null&&(clockInvalid||old.advertisingManifest.expires()<=now);
        if(!security&&!advertising)return;
        FilterIndex index=old.index;
        Protection protection=old.protection;
        AdvertisingProtection ad=old.advertisingProtection;
        if(security){index=index.withoutSecurity();protection=clockInvalid?Protection.CLOCK_INVALID:Protection.EXPIRED;}
        if(advertising){
            index=index.withoutAdvertising();ad=clockInvalid?AdvertisingProtection.CLOCK_INVALID:AdvertisingProtection.EXPIRED;
            baseline=new State(baseline.index.withoutAdvertising(),null,baseline.protection,baseline.loaded,false,
                    baseline.advertisingEnabled,null,ad);
        }
        state=new State(index,security?null:old.manifest,protection,old.loaded,advertising?false:old.downloaded,old.advertisingEnabled,
                advertising?null:old.advertisingManifest,ad);
    }
    private void dropProtection(Protection reason) {
        if (state.manifest != null) state = new State(state.index.withoutSecurity(),null,reason,state.loaded,state.downloaded,state.advertisingEnabled,
                state.advertisingManifest,state.advertisingProtection);
    }
    private State preparedState(Inputs inputs,FilterIndex index,SecurityFeedManifest security,Protection protection){
        return new State(index,security,protection,true,inputs.downloaded,inputs.advertisingEnabled,
                inputs.advertisingManifest,inputs.advertisingProtection);
    }
    private void acceptAdvertising(Inputs inputs){
        if(inputs.advertisingManifest!=null)acceptedAdvertising=inputs.advertisingManifest;
    }
    private void validateAdvertising(Inputs inputs,long now)throws IOException {
        if(advertisingTrust==null)return;
        if(now<0||now<observedTime)throw new IOException("Advertising clock regressed");
        SecurityFeedManifest manifest=inputs.advertisingManifest;
        if(manifest==null){
            if(inputs.advertisingEnabled&&state.advertisingManifest!=null&&state.advertisingManifest.expires()>now)
                throw new IOException("Active signed advertising requires atomic replacement");
            return;
        }
        SecurityFeedManifest.requireFresh(SecurityFeedManifest.Family.ADVERTISING,manifest.expires(),now);
        if(acceptedAdvertising!=null&&(manifest.sequence()<acceptedAdvertising.sequence()||
                manifest.sequence()==acceptedAdvertising.sequence()&&!manifest.sameRecord(acceptedAdvertising)))
            throw new IOException("Advertising candidate superseded");
    }
    private void validateAdvertisingCommit(Inputs inputs)throws IOException {
        if(advertisingTrust==null)return;
        long now=signedClock.getAsLong();RuleParser.checkInterrupted();
        validateAdvertising(inputs,now);observedTime=now;
    }

    /** Explicit disable invalidates outstanding candidates; never an implicit baseline update. */
    synchronized void disableProtection() {
        generation = new Generation(); ready = false;
        dropProtection(Protection.DISABLED);
    }

    /** Runtime serializes writers; preserve the installed baseline for explicit reactivation. */
    synchronized void suspendInstalled(Inputs inputs)throws IOException {
        requireInstalled(inputs);
        if(state.protection!=Protection.DISABLED)
            state=new State(state.index.withoutSecurity(),null,Protection.DISABLED,state.loaded,state.downloaded,state.advertisingEnabled,
                    state.advertisingManifest,state.advertisingProtection);
    }

    /** Requested security is not active until a fresh authenticated record arrives. */
    synchronized void markSecurityUnavailable(Inputs inputs)throws IOException {
        RuleParser.checkInterrupted();
        requireInstalled(inputs);
        if(trust==null||state.manifest!=null)throw new IOException("Unexpected security state");
        state=new State(state.index.withoutSecurity(),null,Protection.UNAVAILABLE,state.loaded,state.downloaded,state.advertisingEnabled,
                state.advertisingManifest,state.advertisingProtection);
    }

    synchronized void markLocalSecurityAbsent(Inputs inputs)throws IOException {
        requireInstalled(inputs);
        if(trust!=null||state.manifest!=null)throw new IOException("Local security trust present");
        state=new State(state.index,null,Protection.NOT_CONFIGURED,state.loaded,state.downloaded,state.advertisingEnabled,
                state.advertisingManifest,state.advertisingProtection);
    }

    /** Invalidate pending candidates before an advertising/exception change is prepared.
     * Keep serving the last complete state until its replacement is available. */
    synchronized Generation beginBaseChange() {
        generation = new Generation(); ready = false; return generation;
    }

    /** Build outside the publication monitor; reject a superseded baseline on commit.
     * Caller supplies exclusive, normalized parsed rules including all exceptions. */
    Inputs installBase(Generation expected, Set<String> deny, Set<String> allow) throws IOException {
        synchronized(this) {
            requirePending(expected);
            if(state.manifest!=null) throw new IOException("Protected baseline requires atomic replacement");
        }
        Inputs inputs=prepareBase(expected,deny,allow,false);
        installBase(inputs,Protection.BASE_ONLY);
        return inputs;
    }

    /** Runtime-only rollback of a failed local preparation under its exclusive writer lock.
     * Caller must establish that persistence was not attempted or that no baseline persistence
     * is needed (local layer toggle). Never restore a published state or manifest:
     * clock expiry remains effective. */
    synchronized void restoreAfterFailedToggle(Inputs previous,Generation pending) {
        if(!ready && generation==pending && previous!=null && previous.generation==lastInstalledGeneration){
            generation=previous.generation;ready=true;
        }
    }

    /** Commit a previously prepared baseline, only when no active protection would be lost.
     * The prebuilt fallback index belongs to the exact immutable input generation. */
    synchronized void installBase(Inputs inputs,Protection reason)throws IOException {
        RuleParser.checkInterrupted();
        requirePending(inputs.generation);
        if(state.manifest!=null) throw new IOException("Protected baseline requires atomic replacement");
        if(reason!=Protection.BASE_ONLY&&reason!=Protection.UNAVAILABLE&&reason!=Protection.DISABLED&&!(reason==Protection.NOT_CONFIGURED&&trust==null)) throw new IOException("Invalid baseline status");
        validateAdvertisingCommit(inputs);
        baseline=preparedState(inputs,inputs.baseline,null,reason);
        state=baseline;acceptAdvertising(inputs);lastInstalledGeneration=generation;ready=true;
    }

    /** Explicit confirmed opt-out during full baseline replacement. Unlike implicit
     * fallback, this may replace an active protected state, in one publication. */
    synchronized void installDisabledBase(Inputs inputs)throws IOException {
        RuleParser.checkInterrupted();
        requirePending(inputs.generation);
        validateAdvertisingCommit(inputs);
        baseline=preparedState(inputs,inputs.baseline,null,Protection.DISABLED);
        state=baseline;acceptAdvertising(inputs);lastInstalledGeneration=generation;ready=true;
    }

    private void requirePending(Generation expected)throws IOException {
        if(expected!=generation||ready)throw new IOException("Baseline superseded or already installed");
    }

    /** Prepare a new baseline without dropping the previously published protection. */
    Inputs prepareBase(Generation expected, Set<String> deny, Set<String> allow) throws IOException {
        return prepareBase(expected,deny,allow,false);
    }
    Inputs prepareBase(Generation expected, Set<String> deny, Set<String> allow,boolean downloaded) throws IOException {
        return prepareBase(expected,deny,allow,downloaded,true);
    }
    Inputs prepareBase(Generation expected, Set<String> deny, Set<String> allow,boolean downloaded,boolean advertisingEnabled) throws IOException {
        return prepareBase(expected,deny,allow,Collections.emptySet(),downloaded,advertisingEnabled);
    }
    Inputs prepareBase(Generation expected, Set<String> deny, Set<String> allow,Set<String> securityAllow,boolean downloaded,boolean advertisingEnabled) throws IOException {
        return prepareBase(expected,deny,allow,securityAllow,downloaded,advertisingEnabled,null);
    }
    /** In signed mode only a record issued by the configured coordinator can supply deny rules.
     * Callers must supply exclusively trusted local advertising exceptions, not legacy feed exceptions. */
    Inputs prepareBase(Generation expected, Set<String> deny, Set<String> allow,Set<String> securityAllow,boolean downloaded,boolean advertisingEnabled,
                       SecurityFeedCoordinator.AdvertisingRecord record)throws IOException {
        RuleParser.checkInterrupted();
        synchronized(this){requirePending(expected);}
        SecurityFeedManifest advertisingManifest=null;
        Set<String> exact=Collections.emptySet();
        if(advertisingTrust!=null){
            if(!deny.isEmpty())throw new IOException("Unsigned advertising rules prohibited");
            if(record!=null){
                if(!advertisingEnabled||!advertisingTrust.matches(record.trust)||record.manifest.family()!=SecurityFeedManifest.Family.ADVERTISING)
                    throw new IOException("Untrusted advertising record");
                ScopedAdvertisingFeed.Parsed extra=reinforced;
                deny=extra==null?record.domains:with(record.domains,extra.suffix);
                exact=extra==null?record.exact:with(record.exact,extra.exact);advertisingManifest=record.manifest;
            }
            downloaded=advertisingManifest!=null;
        }else if(record!=null)throw new IOException("Signed advertising not configured");
        if ((long)deny.size()+exact.size() > RuleParser.MAX_RULES || (long)allow.size()+securityAllow.size() > RuleParser.MAX_RULES)
            throw new IOException("Baseline too large");
        Inputs inputs = new Inputs(expected, Collections.unmodifiableSet(new HashSet<>(deny)),
                Collections.unmodifiableSet(new HashSet<>(allow)),Collections.unmodifiableSet(new HashSet<>(securityAllow)),downloaded,advertisingEnabled,
                advertisingManifest,advertisingTrust!=null,exact);
        RuleParser.checkInterrupted();
        synchronized (this) { requirePending(expected);if(advertisingTrust!=null)validateAdvertising(inputs,signedClock.getAsLong()); }
        return inputs;
    }

    synchronized void validateProtectedBase(Inputs inputs,SecurityFeedCoordinator.Candidate candidate,java.util.function.LongSupplier clock)throws IOException {
        RuleParser.checkInterrupted();
        if(inputs==null||candidate==null||candidate.inputs!=inputs)throw new IOException("Invalid protected baseline");
        requireTrust(candidate.trust);
        long now=clock.getAsLong();
        RuleParser.checkInterrupted();
        requirePending(inputs.generation);
        validateAdvertising(inputs,now);
        validate(candidate.manifest,now);
    }

    synchronized void installProtectedBase(Inputs inputs,SecurityFeedCoordinator.Candidate candidate,java.util.function.LongSupplier clock)throws IOException {
        validateProtectedBase(inputs,candidate,clock);
        baseline=preparedState(inputs,inputs.baseline,null,Protection.BASE_ONLY);
        state=preparedState(inputs,candidate.index,candidate.manifest,Protection.ACTIVE);
        accepted=candidate.manifest;acceptAdvertising(inputs);lastInstalledGeneration=generation;ready=true;
    }

    synchronized boolean isInstalled(Inputs inputs){return ready&&inputs!=null&&inputs.generation==generation;}

    synchronized void requireInstalled(Inputs inputs)throws IOException {
        if(!isInstalled(inputs))
            throw new IOException("Security candidate baseline superseded");
    }

    /** Check whether an authenticated, unchanged disk record is already applied to the
     * exact installed baseline. Respect clock regression, expiry and cancellation. */
    synchronized boolean alreadyApplied(Inputs inputs, SecurityFeedManifest manifest,
                                        java.util.function.LongSupplier clock)throws IOException {
        RuleParser.checkInterrupted();
        requireInstalled(inputs);
        long now=clock.getAsLong();
        RuleParser.checkInterrupted();
        State effective=current(now);
        SecurityFeedManifest.requireFresh(manifest.expires(),now);
        return effective.protection==Protection.ACTIVE&&manifest.sameRecord(effective.manifest);
    }

    /** Only the coordinator can construct a candidate bound to these exact inputs.
     * Called under its operation lock. No I/O or large allocation under this monitor. */
    synchronized void publish(Inputs inputs, SecurityFeedCoordinator.Candidate candidate, java.util.function.LongSupplier clock) throws IOException {
        publish(inputs,candidate,clock.getAsLong());
    }
    synchronized void publish(Inputs inputs, SecurityFeedCoordinator.Candidate candidate, long now) throws IOException {
        RuleParser.checkInterrupted();
        if (!ready || inputs == null || inputs.generation != generation || candidate == null || candidate.inputs != inputs)
            throw new IOException("Security candidate baseline superseded");
        requireTrust(candidate.trust);
        SecurityFeedManifest m = candidate.manifest;
        validate(m, now);
        // Security renewal uses the currently effective advertising baseline, not a
        // retained input whose signed advertising record may have expired meanwhile.
        if(advertisingTrust!=null)dropExpired(false,now);
        state = new State(candidate.index.replaceAdvertising(baseline.index),m,Protection.ACTIVE,baseline.loaded,baseline.downloaded,
                baseline.advertisingEnabled,baseline.advertisingManifest,baseline.advertisingProtection);
        accepted = m;
    }

    private void validate(SecurityFeedManifest m, long now) throws IOException {
        if (now < observedTime) throw new IOException("Security clock regressed");
        SecurityFeedManifest.requireFresh(m.expires(),now);
        if (trust==null||m.family()!=SecurityFeedManifest.Family.SECURITY||!trust.source.equals(m.source()) || (accepted != null && (m.sequence() < accepted.sequence() ||
                (m.sequence() == accepted.sequence() && (m.expires() != accepted.expires() ||
                        m.length() != accepted.length() || !java.security.MessageDigest.isEqual(m.digest(), accepted.digest()))))))
            throw new IOException("Security candidate superseded or wrong source");
        observedTime = now;
    }
}
