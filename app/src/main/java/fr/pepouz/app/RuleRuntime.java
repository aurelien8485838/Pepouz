package fr.pepouz.app;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;

/** Shared baseline lifecycle. The production constructor has no trusted security provider.
 * Configured construction is reserved for an explicitly qualified, fixed trust configuration.
 * Reads never take the writer lock or perform disk/network I/O. */
final class RuleRuntime {
    interface Persist { void commit() throws IOException; }
    private final SecurityRulePublication gate;
    private final SecurityFeedCoordinator coordinator, advertisingCoordinator;
    private final LongSupplier clock;
    private final String manifestEndpoint, advertisingManifestEndpoint;
    // Null unless an approved build configures renewable root-signed mandates.
    private SecurityFeedCoordinator.MandateSource advertisingMandates;
    private boolean replacing;
    private boolean securityEnabled=true;
    private boolean advertisingEnabled=true;
    // Retained only in explicitly configured runtimes; never in the historical production path.
    private SecurityRulePublication.Inputs installed;
    private volatile SecurityRulePublication.State ordinary=SecurityRulePublication.State.plain(
            new FilterIndex(Collections.emptySet(),Collections.emptySet()),false,false);

    RuleRuntime(){gate=null;coordinator=null;advertisingCoordinator=null;clock=null;manifestEndpoint=null;advertisingManifestEndpoint=null;}

    RuleRuntime(Path directory,String source,String endpoint,PublicKey key,LongSupplier clock)throws IOException {
        this(directory,source,endpoint,key,clock,(url,manifest)->SecurityFeedTransport.download(url,url,manifest));
    }

    RuleRuntime(Path directory,String source,String endpoint,PublicKey key,LongSupplier clock,
                SecurityFeedCoordinator.Download download)throws IOException {
        this(directory,source,endpoint,key,clock,download,null);
    }

    RuleRuntime(Path directory,String source,String endpoint,PublicKey key,LongSupplier clock,
                SecurityFeedCoordinator.Download download,String manifestEndpoint)throws IOException {
        this(directory,source,endpoint,key,clock,download,manifestEndpoint,null,null,null,null,null);
    }

    /** Explicit signed-only advertising mode. All trust parameters come from local configuration.
     * No production key, endpoint, scheduler or Android preference is supplied here. */
    RuleRuntime(Path directory,String source,String endpoint,PublicKey key,LongSupplier clock,
                SecurityFeedCoordinator.Download download,String manifestEndpoint,
                String advertisingSource,String advertisingEndpoint,PublicKey advertisingKey,
                SecurityFeedCoordinator.Download advertisingDownload,String advertisingManifestEndpoint)throws IOException {
        this(directory,source,endpoint,key,clock,download,manifestEndpoint,advertisingSource,advertisingEndpoint,advertisingKey,
                advertisingDownload,advertisingManifestEndpoint,null,null);
    }

    /** Explicit local delegation configuration; never inferred from downloaded metadata. */
    RuleRuntime(Path directory,String source,String endpoint,PublicKey key,LongSupplier clock,
                SecurityFeedCoordinator.Download download,String manifestEndpoint,
                String advertisingSource,String advertisingEndpoint,PublicKey advertisingKey,
                SecurityFeedCoordinator.Download advertisingDownload,String advertisingManifestEndpoint,
                DelegatedFeedTrust securityDelegation,DelegatedFeedTrust advertisingDelegation)throws IOException {
        if(securityDelegation!=null)securityDelegation.requireConfiguration(SecurityFeedManifest.Family.SECURITY,source,key);
        if(advertisingDelegation!=null)advertisingDelegation.requireConfiguration(SecurityFeedManifest.Family.ADVERTISING,advertisingSource,advertisingKey);
        if(manifestEndpoint!=null)SecurityFeedTransport.authorized(manifestEndpoint,manifestEndpoint);
        this.manifestEndpoint=manifestEndpoint;
        this.clock=Objects.requireNonNull(clock);
        this.advertisingManifestEndpoint=advertisingManifestEndpoint;
        boolean signed=advertisingSource!=null||advertisingEndpoint!=null||advertisingKey!=null||advertisingDownload!=null||advertisingManifestEndpoint!=null;
        if(signed&&(advertisingSource==null||advertisingEndpoint==null||advertisingKey==null||advertisingDownload==null))
            throw new IOException("Incomplete signed advertising configuration");
        if(advertisingManifestEndpoint!=null)SecurityFeedTransport.authorized(advertisingManifestEndpoint,advertisingManifestEndpoint);
        SecurityFeedCoordinator.Trust advertisingTrust=signed?new SecurityFeedCoordinator.Trust(advertisingSource,advertisingEndpoint,advertisingKey,SecurityFeedManifest.Family.ADVERTISING):null;
        boolean localSecurity=source!=null||endpoint!=null||key!=null||download!=null||manifestEndpoint!=null;
        if(!localSecurity&&!signed)throw new IOException("No configured signed family");
        if(localSecurity&&(source==null||endpoint==null||key==null||download==null))throw new IOException("Incomplete local security configuration");
        gate=new SecurityRulePublication(source,endpoint,key,advertisingTrust,clock);
        if(signed&&localSecurity&&((java.security.interfaces.RSAPublicKey)key).getModulus().equals(
                ((java.security.interfaces.RSAPublicKey)advertisingKey).getModulus()))
            throw new IOException("Independent signing keys required");
        coordinator=localSecurity?(securityDelegation==null?
                new SecurityFeedCoordinator(directory,source,endpoint,key,Collections.emptySet(),Collections.emptySet(),clock,download):
                new SecurityFeedCoordinator(directory,securityDelegation,endpoint,Collections.emptySet(),Collections.emptySet(),clock,download)):null;
        advertisingCoordinator=signed?(advertisingDelegation==null?
                new SecurityFeedCoordinator(directory,advertisingSource,advertisingEndpoint,advertisingKey,
                    Collections.emptySet(),Collections.emptySet(),clock,advertisingDownload,SecurityFeedManifest.Family.ADVERTISING):
                new SecurityFeedCoordinator(directory,advertisingDelegation,advertisingEndpoint,
                    Collections.emptySet(),Collections.emptySet(),clock,advertisingDownload)):null;
    }

    synchronized void initializeSecurityChoice(boolean enabled)throws IOException {
        if(gate==null||installed!=null||replacing)throw new IOException("Security initialization unavailable");
        securityEnabled=enabled;
    }

    /** Initialization only; the effective state is published by the first replaceBase. */
    synchronized void initializeAdvertisingChoice(boolean enabled)throws IOException {
        if(gate==null||installed!=null||replacing)throw new IOException("Advertising initialization unavailable");
        advertisingEnabled=enabled;
    }

    /** Initialization only. The source must be bound to one build-approved route. */
    synchronized void initializeAdvertisingMandates(SecurityFeedCoordinator.MandateSource source)throws IOException {
        if(advertisingCoordinator==null||installed!=null||replacing||advertisingMandates!=null)
            throw new IOException("Mandate initialization unavailable");
        advertisingMandates=Objects.requireNonNull(source);
    }

    /** Before the next full publication: choose the optional rules without publishing anything. */
    synchronized void prepareReinforced(ScopedAdvertisingFeed.Parsed rules)throws IOException {
        if(replacing)throw new IOException("Reentrant rule publication");
        if(advertisingCoordinator!=null)gate.reinforce(rules);
    }
    /** Apply or remove the optional rules at once, in one publication. On failure the former choice stays in force. */
    synchronized void setReinforced(ScopedAdvertisingFeed.Parsed rules)throws IOException {
        RuleParser.checkInterrupted();
        if(replacing||advertisingCoordinator==null||installed==null)throw new IOException("Reinforced switch unavailable");
        ScopedAdvertisingFeed.Parsed before=gate.reinforced();
        if((before==null)==(rules==null))return;
        SecurityRulePublication.Inputs previous=installed;
        gate.requireInstalled(previous);
        gate.reinforce(rules);
        // Without advertising filter there is nothing to publish: the choice waits for it.
        if(!advertisingEnabled)return;
        replacing=true;
        try{advertisingCoordinator.useAdvertisingRecord(true,record->setAdvertisingEnabledLocked(true,previous,record));}
        catch(IOException|RuntimeException failure){if(installed==previous)gate.reinforce(before);throw failure;}
        finally{replacing=false;}
    }

    // Null unless an approved build knows a second, automatic advertising route.
    private String automaticBody,automaticManifest;
    private SecurityFeedCoordinator.MandateSource automaticMandates;
    /** Initialization only. The former route stays the fallback until a root-signed open mandate has been received. */
    synchronized void initializeAutomaticAdvertising(String body,String manifest,SecurityFeedCoordinator.MandateSource mandates,ListLimits limits)throws IOException {
        if(advertisingCoordinator==null||installed!=null||replacing||automaticManifest!=null)throw new IOException("Automatic route unavailable");
        SecurityFeedTransport.authorized(body,body);SecurityFeedTransport.authorized(manifest,manifest);
        advertisingCoordinator.limit(limits);
        automaticBody=body;automaticMandates=Objects.requireNonNull(mandates);automaticManifest=manifest;
    }
    /** Initialization only: what no signed threat list may do on this phone. */
    synchronized void initializeThreatLimits(ListLimits limits)throws IOException {
        if(coordinator==null||installed!=null||replacing)throw new IOException("Threat limits unavailable");
        coordinator.limit(limits);
    }

    SecurityRulePublication.State current(){return gate==null?ordinary:gate.current(clock);}

    /** All writers pass through this method. The input sets belong exclusively to the caller
     * until return. Only configured runtimes retain immutable inputs for security refresh. */
    synchronized void replaceBase(Set<String> deny,Set<String> allow,boolean downloaded,Persist persist)throws IOException {
        replaceBase(deny,allow,downloaded,persist,securityEnabled,advertisingEnabled);
    }

    /** Apply confirmed choices in the same publication, not as separate toggles. */
    synchronized void replaceBase(Set<String> deny,Set<String> allow,boolean downloaded,Persist persist,
                                  boolean security,boolean advertising)throws IOException {
        replaceBase(deny,allow,Collections.emptySet(),downloaded,persist,security,advertising);
    }

    /** Security exceptions are explicit inputs, never inherited from the advertising allowlist. */
    synchronized void replaceBase(Set<String> deny,Set<String> allow,Set<String> securityAllow,boolean downloaded,Persist persist,
                                  boolean security,boolean advertising)throws IOException {
        Objects.requireNonNull(persist);RuleParser.checkInterrupted();
        if(replacing)throw new IOException("Reentrant rule publication");
        replacing=true;
        try{replaceBaseLocked(deny,allow,securityAllow,downloaded,persist,security,advertising);}finally{replacing=false;}
    }

    private void replaceBaseLocked(Set<String> deny,Set<String> allow,Set<String> securityAllow,boolean downloaded,Persist persist,boolean security,boolean advertising)throws IOException {
        if(gate==null){
            FilterIndex index=new FilterIndex(deny,allow);
            RuleParser.checkInterrupted();
            persist.commit();
            ordinary=SecurityRulePublication.State.plain(index,true,downloaded);
            return;
        }
        if(advertisingCoordinator!=null){
            if(!deny.isEmpty())throw new IOException("Unsigned advertising rules prohibited");
            if(advertising){
                // Lock order: runtime -> advertising coordinator -> security coordinator -> gate.
                // Publication failures must not be interpreted as a missing signed record.
                advertisingCoordinator.useAdvertisingRecord(true,record->replacePreparedBaseLocked(deny,allow,securityAllow,
                        downloaded,persist,security,true,record));
                return;
            }
        }
        replacePreparedBaseLocked(deny,allow,securityAllow,downloaded,persist,security,advertising,null);
    }

    private void replacePreparedBaseLocked(Set<String> deny,Set<String> allow,Set<String> securityAllow,boolean downloaded,Persist persist,
            boolean security,boolean advertising,SecurityFeedCoordinator.AdvertisingRecord record)throws IOException {
        // Observe expiry before preparing a replacement, preserving an otherwise active state.
        gate.current(clock);
        SecurityRulePublication.Inputs previous=installed;
        installed=null;
        SecurityRulePublication.Generation pending=gate.beginBaseChange();
        SecurityRulePublication.Inputs inputs=null;
        boolean[] attempted={false};
        Persist tracked=()->{attempted[0]=true;persist.commit();};
        try {
            inputs=gate.prepareBase(pending,deny,allow,securityAllow,downloaded,advertising,record);
            RuleParser.checkInterrupted();
            if(!security){
                tracked.commit();
                gate.installDisabledBase(inputs);
            }else if(coordinator==null){
                tracked.commit();
                gate.installBase(inputs,SecurityRulePublication.Protection.NOT_CONFIGURED);
            }else {
                try {coordinator.installProtectedBase(gate,inputs,tracked);}
                catch(IOException unavailable){
                    // Never retry persistence, silently drop active protection, or hide cancellation.
                    if(attempted[0]||unavailable instanceof InterruptedIOException||Thread.currentThread().isInterrupted()
                            ||gate.current(clock).manifest!=null)throw unavailable;
                    RuleParser.checkInterrupted();
                    tracked.commit();
                    gate.installBase(inputs,SecurityRulePublication.Protection.UNAVAILABLE);
                }
            }
            installed=inputs;
            securityEnabled=security;advertisingEnabled=advertising;
        } catch(IOException|RuntimeException failure) {
            // A close failure can occur after complete publication. Keep the actual generation.
            if(inputs!=null&&gate.isInstalled(inputs)){
                installed=inputs;securityEnabled=security;advertisingEnabled=advertising;
            }
            // Only rollback a preparation that never attempted persistence. Once a write was
            // attempted, disk may differ from the old baseline: require full reconstruction.
            else if(!attempted[0]&&previous!=null){
                gate.restoreAfterFailedToggle(previous,pending);
                if(gate.isInstalled(previous))installed=previous;
            }
            throw failure;
        }
    }

    /** Configured runtime only; no preference, network or VPN lifecycle changes.
     * Preserve original advertising rules and all exceptions for subsequent reactivation. */
    synchronized void setAdvertisingEnabled(boolean enabled)throws IOException {
        RuleParser.checkInterrupted();
        if(replacing||gate==null||installed==null)throw new IOException("Advertising switch unavailable");
        if(enabled==advertisingEnabled)return;
        SecurityRulePublication.Inputs previous=installed;
        gate.requireInstalled(previous);
        replacing=true;
        try {
            if(advertisingCoordinator!=null&&enabled)
                advertisingCoordinator.useAdvertisingRecord(true,record->setAdvertisingEnabledLocked(enabled,previous,record));
            else setAdvertisingEnabledLocked(enabled,previous,null);
        } finally { replacing=false; }
    }

    private void setAdvertisingEnabledLocked(boolean enabled,SecurityRulePublication.Inputs previous,
            SecurityFeedCoordinator.AdvertisingRecord record)throws IOException {
        SecurityRulePublication.Inputs next=null;
        SecurityRulePublication.Generation pending=null;
        try {
            gate.current(clock);
            pending=gate.beginBaseChange();
            next=gate.prepareBase(pending,advertisingCoordinator==null?previous.originalDeny:Collections.emptySet(),
                    previous.allow,previous.securityAllow,previous.downloaded,enabled,record);
            RuleParser.checkInterrupted();
            if(!securityEnabled)gate.installBase(next,SecurityRulePublication.Protection.DISABLED);
            else if(coordinator==null)gate.installBase(next,SecurityRulePublication.Protection.NOT_CONFIGURED);
            else {
                try{coordinator.installProtectedBase(gate,next);}
                catch(IOException unavailable){
                    if(unavailable instanceof InterruptedIOException||Thread.currentThread().isInterrupted()
                            ||gate.current(clock).manifest!=null)throw unavailable;
                    gate.installBase(next,SecurityRulePublication.Protection.UNAVAILABLE);
                }
            }
            installed=next;
            advertisingEnabled=enabled;
        } catch(IOException|RuntimeException failure) {
            // A resource-close failure can follow publication. Do not revive the old generation
            // if the new complete state was already installed; report the error to the caller.
            if(next!=null&&gate.isInstalled(next)){
                installed=next;
                advertisingEnabled=enabled;
            }else if(pending!=null)gate.restoreAfterFailedToggle(previous,pending);
            throw failure;
        }
    }

    /** Local switch only. Enabling reauthenticates disk; absent or expired feed stays unavailable; other failures leave the layer disabled.
     * Serialized with all other writes; no network or persistence of preferences here. */
    synchronized void setSecurityEnabled(boolean enabled)throws IOException {
        RuleParser.checkInterrupted();
        if(replacing||gate==null||installed==null)throw new IOException("Security switch unavailable");
        if(enabled==securityEnabled)return;
        replacing=true;
        try {
            if(enabled&&coordinator==null)gate.markLocalSecurityAbsent(installed);
            else if(enabled){
                try{coordinator.publishCurrent(gate,installed);}
                catch(SecurityFeedStore.NoFreshFeed unavailable){
                    RuleParser.checkInterrupted();
                    gate.current(clock);
                    gate.markSecurityUnavailable(installed);
                }
            }
            else gate.suspendInstalled(installed);
            securityEnabled=enabled;
        } finally {replacing=false;}
    }

    /** Explicit refresh only for an approved configuration and a successfully installed baseline. */
    synchronized void refreshSecurity(String source,long sequence,long expires,int length,
                                      byte[] digest,byte[] signature)throws IOException {
        RuleParser.checkInterrupted();
        if(!securityEnabled||replacing||coordinator==null||installed==null)throw new IOException("Security refresh unavailable");
        replacing=true;
        try{coordinator.updateCurrent(gate,installed,source,sequence,expires,length,digest,signature);}
        finally{replacing=false;}
    }

    /** Untrusted transport bytes are decoded before entering the existing authenticated update path. */
    void refreshSecurity(byte[] envelope)throws IOException {
        RuleParser.checkInterrupted();
        SecurityManifestWire.Declaration d=SecurityManifestWire.decode(envelope);
        refreshSecurity(d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());
    }

    interface ManifestDownload { byte[] fetch(SecurityFeedManifest.Family family, String endpoint) throws IOException; }

    enum SignedCheck {NOT_CONFIGURED, DISABLED, NOT_DUE, VERIFIED}
    boolean usesSignedAdvertising(){return advertisingCoordinator!=null;}
    boolean hasRenewalEndpoint(SecurityFeedManifest.Family family){
        Objects.requireNonNull(family);
        return family==SecurityFeedManifest.Family.SECURITY?manifestEndpoint!=null:advertisingManifestEndpoint!=null;
    }
    /** Worker-only maintenance. Endpoint and trust must already be configured locally.
     * Scheduling timestamps are merely hints, never evidence of active protection. */
    synchronized SignedCheck maintainSigned(SecurityFeedManifest.Family family,boolean requested,
            boolean manual,long lastSuccess,ManifestDownload download)throws IOException{
        RuleParser.checkInterrupted();
        if(!hasRenewalEndpoint(family))return SignedCheck.NOT_CONFIGURED;
        boolean security=family==SecurityFeedManifest.Family.SECURITY;
        if(!requested)return SignedCheck.DISABLED;
        if(!(security?securityEnabled:advertisingEnabled))throw new IOException("Requested signed protection not applied");
        if(installed==null||replacing)throw new IOException("Signed maintenance requires an installed baseline");
        long now=clock.getAsLong();
        if(now<0)throw new IOException("Invalid maintenance clock");
        SecurityRulePublication.State before=current();
        SecurityFeedManifest manifest=security?before.manifest:before.advertisingManifest;
        if(!RefreshPlan.signedDue(manual,lastSuccess,now,manifest==null?0:manifest.expires()))return SignedCheck.NOT_DUE;
        if(security)renewSecurity(true,download);else renewAdvertising(true,download);
        RuleParser.checkInterrupted();
        SecurityRulePublication.State after=current();
        if((security?after.manifest:after.advertisingManifest)==null)
            throw new IOException("Signed maintenance not applied");
        return SignedCheck.VERIFIED;
    }

    /** Bind transport authorization to the endpoint configured for the requested family,
     * rather than comparing an endpoint to itself. No response can choose this route. */
    byte[] downloadConfiguredManifest(SecurityFeedManifest.Family family,String requested)throws IOException {
        if(family==null)throw new IOException("Missing locally configured feed family");
        String configured=family==SecurityFeedManifest.Family.SECURITY?manifestEndpoint:advertisingManifestEndpoint;
        if(family==SecurityFeedManifest.Family.ADVERTISING&&automaticManifest!=null&&automaticManifest.equals(requested))configured=automaticManifest;
        return SecurityFeedTransport.downloadManifest(family,configured,requested);
    }

    /** Explicit renewal from local approved configuration, never from a feed declaration.
     * Caller must run off the UI thread. No scheduler or endpoint is enabled here. */
    SecurityFeedCoordinator.RenewalResult renewSecurity(boolean authorized) throws IOException {
        return renewSecurity(authorized,this::downloadConfiguredManifest);
    }

    synchronized SecurityFeedCoordinator.RenewalResult renewSecurity(boolean authorized, ManifestDownload download) throws IOException {
        RuleParser.checkInterrupted();
        if (!authorized || !securityEnabled || replacing || coordinator == null || installed == null || manifestEndpoint == null)
            throw new IOException("Security renewal unavailable");
        replacing=true;
        try {
            byte[] envelope=Objects.requireNonNull(download).fetch(SecurityFeedManifest.Family.SECURITY,manifestEndpoint);
            RuleParser.checkInterrupted();
            SecurityManifestWire.Declaration d=SecurityManifestWire.decode(envelope);
            return coordinator.renewCurrent(gate,installed,d);
        } finally { replacing=false; }
    }

    /** Signed advertising renewal. The endpoint is fixed by local configuration and the
     * declaration is family-bound. An unchanged effective record does not rebuild the index.
     * A committed but not applied record can be recovered by the next authorized renewal. */
    SecurityFeedCoordinator.RenewalResult renewAdvertising(boolean authorized)throws IOException {
        return renewAdvertising(authorized,this::downloadConfiguredManifest);
    }
    synchronized SecurityFeedCoordinator.RenewalResult renewAdvertising(boolean authorized,ManifestDownload download)throws IOException {
        RuleParser.checkInterrupted();
        if(!authorized||!advertisingEnabled||replacing||advertisingCoordinator==null||installed==null||advertisingManifestEndpoint==null)
            throw new IOException("Advertising renewal unavailable");
        replacing=true;
        try {
            gate.requireInstalled(installed);
            Objects.requireNonNull(download);
            SecurityFeedCoordinator.RenewalResult staged=null;
            if(automaticManifest!=null)try{
                staged=advertisingCoordinator.renewAdvertising(advertisingDeclaration(download,automaticManifest),automaticMandates,automaticBody);
            }catch(IOException refused){
                // Nothing there yet, or nothing acceptable: the route signed word for word by the root still serves this phone.
                if(refused instanceof InterruptedIOException&&!(refused instanceof java.net.SocketTimeoutException)
                        ||Thread.currentThread().isInterrupted()||advertisingCoordinator.automatic())throw refused;
            }
            if(staged==null)staged=advertisingCoordinator.renewAdvertising(advertisingDeclaration(download,advertisingManifestEndpoint),advertisingMandates);
            boolean changed=applyAdvertisingRecordLocked();
            return staged==SecurityFeedCoordinator.RenewalResult.UPDATED?staged:
                    changed?SecurityFeedCoordinator.RenewalResult.RECOVERED:SecurityFeedCoordinator.RenewalResult.UNCHANGED;
        } finally { replacing=false; }
    }

    private static SecurityManifestWire.Declaration advertisingDeclaration(ManifestDownload download,String endpoint)throws IOException {
        byte[] envelope=download.fetch(SecurityFeedManifest.Family.ADVERTISING,endpoint);
        RuleParser.checkInterrupted();
        return SecurityManifestWire.decode(SecurityFeedManifest.Family.ADVERTISING,envelope);
    }

    /** Recover the latest authenticated advertising record without downloading or persisting
     * preferences. A previous incomplete write may require a full replaceBase first. */
    synchronized void recoverAdvertising()throws IOException {
        RuleParser.checkInterrupted();
        if(!advertisingEnabled||replacing||advertisingCoordinator==null||installed==null)
            throw new IOException("Advertising recovery unavailable");
        replacing=true;
        try{gate.requireInstalled(installed);applyAdvertisingRecordLocked();}
        finally{replacing=false;}
    }

    private boolean applyAdvertisingRecordLocked()throws IOException {
        SecurityRulePublication.Inputs previous=installed;
        boolean[] changed={false};
        advertisingCoordinator.useAdvertisingRecord(false,record->{
            SecurityRulePublication.State effective=gate.current(clock);
            if(effective.advertisingActive()&&record.manifest.sameRecord(effective.advertisingManifest))return;
            setAdvertisingEnabledLocked(true,previous,record);
            changed[0]=true;
        });
        return changed[0];
    }

    /** Explicit reconciliation after a possibly committed refresh. Never downloads or rewrites
     * the baseline; reauthenticates disk and checks the exact installed generation. */
    synchronized void recoverSecurity() throws IOException {
        RuleParser.checkInterrupted();
        if(!securityEnabled||replacing||coordinator==null||installed==null)throw new IOException("Security recovery unavailable");
        replacing=true;
        try{coordinator.publishCurrent(gate,installed);}
        finally{replacing=false;}
    }

}
