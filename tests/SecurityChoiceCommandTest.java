package fr.pepouz.app;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicReference;
final class SecurityChoiceCommandTest {
    private static int n;
    private static void ok(boolean b){n++;if(!b)throw new AssertionError(n);}
    public static void main(String[] args){
        SecurityChoiceCommand c=new SecurityChoiceCommand();
        AtomicReference<Runnable> queued=new AtomicReference<>();
        AtomicReference<Boolean> applied=new AtomicReference<>();
        ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.IDLE);
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,false,applied::set,queued::set));
        ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.BUSY);ok(applied.get()==null);
        ok(!c.submit(SecurityChoiceCommand.Layer.SECURITY,true,applied::set,r->{throw new AssertionError();}));
        queued.get().run();ok(Boolean.FALSE.equals(applied.get()));ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.IDLE);
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,true,v->{throw new IOException();},Runnable::run));ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.FAILED);
        ok(!c.submit(SecurityChoiceCommand.Layer.SECURITY,true,applied::set,r->{throw new IllegalStateException();}));ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.FAILED);
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,true,applied::set,Runnable::run));ok(Boolean.TRUE.equals(applied.get()));ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.IDLE);
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,false,v->{throw new InterruptedException();},Runnable::run));ok(Thread.interrupted());ok(c.snapshot().state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.FAILED);
        // A single command gate serves two independently persisted choices.
        AtomicReference<Boolean> adChoice=new AtomicReference<>(true), cyberChoice=new AtomicReference<>(true);
        ok(c.submit(SecurityChoiceCommand.Layer.ADVERTISING,false,adChoice::set,queued::set));
        ok(!c.submit(SecurityChoiceCommand.Layer.SECURITY,false,cyberChoice::set,Runnable::run));
        ok(adChoice.get()&&cyberChoice.get());
        queued.get().run();ok(!adChoice.get()&&cyberChoice.get());
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,false,cyberChoice::set,Runnable::run));
        ok(!adChoice.get()&&!cyberChoice.get());
        // A failed layer remains failed while the other layer runs and succeeds.
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,true,v->{throw new IOException();},Runnable::run));
        ok(c.submit(SecurityChoiceCommand.Layer.ADVERTISING,true,adChoice::set,queued::set));
        SecurityChoiceCommand.Snapshot pending=c.snapshot();
        ok(pending.busy==SecurityChoiceCommand.Layer.ADVERTISING);
        ok(pending.securityFailed);
        ok(!c.submit(SecurityChoiceCommand.Layer.SECURITY,true,cyberChoice::set,Runnable::run));
        queued.get().run();
        ok(c.snapshot().securityFailed&&!c.snapshot().advertisingFailed);
        ok(c.submit(SecurityChoiceCommand.Layer.ADVERTISING,false,v->{throw new IOException();},Runnable::run));
        ok(c.snapshot().securityFailed&&c.snapshot().advertisingFailed);
        ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,true,cyberChoice::set,Runnable::run));
        ok(!c.snapshot().securityFailed&&c.snapshot().advertisingFailed);
        ok(!c.submit(SecurityChoiceCommand.Layer.SECURITY,false,cyberChoice::set,r->{throw new IllegalStateException();}));
        ok(c.snapshot().securityFailed&&c.snapshot().advertisingFailed);
        ok(c.submit(SecurityChoiceCommand.Layer.ADVERTISING,true,adChoice::set,Runnable::run));
        ok(c.snapshot().securityFailed&&!c.snapshot().advertisingFailed);
        ok(pending.busy==SecurityChoiceCommand.Layer.ADVERTISING&&pending.securityFailed);
        // A failed persistence/submission cannot be healed by an unrelated rebuild,
        // even if the old choice already happens to match the effective configuration.
        SecurityChoiceCommand.Failure unconfirmed=c.snapshot().failure(SecurityChoiceCommand.Layer.SECURITY);
        ok(unconfirmed!=null&&!unconfirmed.saved());
        ok(unconfirmed.unresolved(true,false,false,Long.MAX_VALUE));
        for(boolean target:new boolean[]{false,true}){
            ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,target,v->{throw new SecurityChoiceCommand.ApplicationFailure(7,new IOException());},Runnable::run));
            SecurityChoiceCommand.Failure saved=c.snapshot().failure(SecurityChoiceCommand.Layer.SECURITY);
            ok(saved!=null&&saved.saved()&&saved.target==target);
            ok(saved.unresolved(true,target,target,6)); // old observation
            ok(saved.unresolved(true,target,target,7)); // same publication
            ok(saved.unresolved(true,target,target,-1)); // overlapping writer
            ok(saved.unresolved(false,target,target,8)); // unloaded/unconfigured
            ok(saved.unresolved(true,!target,target,8)); // different preference
            ok(saved.unresolved(true,target,!target,8)); // different applied choice
            ok(!saved.unresolved(true,target,target,8)); // complete newer publication
            ok(c.submit(SecurityChoiceCommand.Layer.ADVERTISING,target,v->{throw new IOException();},Runnable::run));
            ok(c.snapshot().failure(SecurityChoiceCommand.Layer.SECURITY)==saved);
            SecurityChoiceCommand.Failure adFailure=c.snapshot().failure(SecurityChoiceCommand.Layer.ADVERTISING);
            ok(adFailure.unresolved(true,target,target,8));
            ok(c.submit(SecurityChoiceCommand.Layer.SECURITY,target,cyberChoice::set,Runnable::run));
            ok(c.snapshot().failure(SecurityChoiceCommand.Layer.SECURITY)==null&&c.snapshot().failure(SecurityChoiceCommand.Layer.ADVERTISING)==adFailure);
        }
        // A proven recovery clears the historical failure once, not just for one render.
        SecurityChoiceCommand r=new SecurityChoiceCommand();
        ok(r.submit(SecurityChoiceCommand.Layer.SECURITY,false,v->{throw new SecurityChoiceCommand.ApplicationFailure(7,new IOException());},Runnable::run));
        ok(r.submit(SecurityChoiceCommand.Layer.ADVERTISING,true,v->{throw new IOException();},Runnable::run));
        SecurityChoiceCommand.Snapshot failed=r.snapshot();
        ok(r.reconcile(failed,true,false,false,true,true,7)==failed);
        ok(r.reconcile(failed,true,false,true,true,true,8)==failed);
        ok(r.reconcile(failed,true,false,false,true,true,-1)==failed);
        ok(r.submit(SecurityChoiceCommand.Layer.ADVERTISING,false,v->{throw new IOException();},queued::set));
        SecurityChoiceCommand.Snapshot busy=r.snapshot();
        ok(r.reconcile(failed,true,false,false,true,true,8)==busy);
        ok(r.reconcile(busy,true,false,false,true,true,8)==busy);
        queued.get().run();
        SecurityChoiceCommand.Snapshot latest=r.snapshot();
        ok(r.reconcile(failed,true,false,false,false,false,8)==latest); // stale observation
        SecurityChoiceCommand.Snapshot resolved=r.reconcile(latest,true,false,false,false,false,8);
        ok(resolved!=latest&&!resolved.securityFailed&&resolved.advertisingFailed);
        ok(resolved.state(SecurityChoiceCommand.Layer.SECURITY)==SecurityChoiceCommand.State.IDLE);
        ok(resolved.advertisingFailure==latest.advertisingFailure);
        ok(r.reconcile(resolved,false,false,true,true,false,-1)==resolved); // no old error revival
        ok(latest.securityFailed&&latest.advertisingFailed);
        System.out.println("SecurityChoiceCommand: "+n+" assertions OK");
    }
}
