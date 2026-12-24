package fr.pepouz.app;

/** Exhaustive candidate gate combinations; does not activate a resolver. */
public final class H4AdmissionTest {
    public static void main(String[] args) {
        int checks=0;
        for(int bits=0;bits<32;bits++) {
            boolean enabled=(bits&1)!=0, exceptions=(bits&2)!=0,
                policy=(bits&4)!=0, primary=(bits&8)!=0, backup=(bits&16)!=0;
            H4Admission.Outcome actual=H4Admission.evaluate(enabled,exceptions,policy,primary,backup);
            H4Admission.Outcome expected=!enabled?H4Admission.Outcome.DISABLED_BY_CHOICE:
                exceptions?H4Admission.Outcome.EXCEPTIONS_INCOMPATIBLE:
                !policy?H4Admission.Outcome.NOT_QUALIFIED:
                !(primary&&backup)?H4Admission.Outcome.NO_QUALIFIED_ROUTE:
                H4Admission.Outcome.ELIGIBLE_FOR_REVIEW;
            if(actual!=expected || (actual==H4Admission.Outcome.ELIGIBLE_FOR_REVIEW && bits!=29))
                throw new AssertionError("H4 admission combination "+bits);
            checks++;
            for(boolean safeRouting:new boolean[]{false,true}) {
                H4Admission.Outcome v12=H4Admission.evaluateV12(enabled,exceptions,policy,primary,backup,safeRouting);
                H4Admission.Outcome expectedV12=!enabled?H4Admission.Outcome.DISABLED_BY_CHOICE:
                    exceptions?H4Admission.Outcome.EXCEPTIONS_INCOMPATIBLE:
                    !policy?H4Admission.Outcome.NOT_QUALIFIED:
                    !(primary&&backup&&safeRouting)?H4Admission.Outcome.NO_QUALIFIED_ROUTE:
                    H4Admission.Outcome.ELIGIBLE_FOR_REVIEW;
                if(v12!=expectedV12 || (v12==H4Admission.Outcome.ELIGIBLE_FOR_REVIEW && (bits!=29 || !safeRouting)))
                    throw new AssertionError("V1.2 H4 combination "+bits+" safeRouting="+safeRouting);
                checks++;
            }
        }
        if(H4Admission.APPROVED_ROUTE || H4Admission.routeEnabled(false))
            throw new AssertionError("Production route must remain locked");
        checks++;
        if(!H4Admission.routeEnabled(true))
            throw new AssertionError("Qualified providers unavailable for debug recipe");
        checks++;
        try {
            Resolver.Upstream blocked=H4Admission.tunnelUpstream(true,true,true);
            try {
                blocked.resolve(NetworkTest.query());
                throw new AssertionError("Incompatible exception silently bypassed");
            } catch(java.io.IOException expected) {
                checks++;
            }
            if(H4Admission.tunnelUpstream(true,false,true)==null ||
               H4Admission.tunnelUpstream(false,false,true)==null ||
               H4Admission.tunnelUpstream(true,false,false)==null)
                throw new AssertionError("Missing route factory");
            checks+=3;
        } catch(java.io.IOException unexpected) {
            throw new AssertionError("Route construction failed",unexpected);
        }
        System.out.println("H4 admission candidate : "+checks+" assertions OK");
    }
}
