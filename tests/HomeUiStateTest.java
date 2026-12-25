package fr.pepouz.app;

public final class HomeUiStateTest {
    private static int checks;
    private static void check(boolean value) {
        if (!value) throw new AssertionError("Home presentation assertion " + (checks + 1));
        checks++;
    }
    public static void main(String[] args) {
        for (boolean active : new boolean[]{false,true})
            for (boolean recovering : new boolean[]{false,true})
                for (boolean error : new boolean[]{false,true})
                    for (boolean outage : new boolean[]{false,true})
                    for (TcpHealth.State health : TcpHealth.State.values()) {
                        HomeUiState ui=HomeUiState.resolve(active,recovering,health,error,outage);
                        check(ui.full() == (active && !recovering && !outage && health==TcpHealth.State.READY));
                        check(ui.warning() == (!recovering && ((!active && error) || (active && (outage || health==TcpHealth.State.DEGRADED)))));
                        if (recovering) check(ui==HomeUiState.RECONNECTING);
                        else if (!active) check(ui==(error?HomeUiState.INCIDENT:HomeUiState.PAUSED));
                        else if (outage) check(ui==(health==TcpHealth.State.DEGRADED?HomeUiState.DNS_OUTAGE_UDP_ONLY:HomeUiState.DNS_OUTAGE));
                        else if (health==TcpHealth.State.READY) check(ui==HomeUiState.ACTIVE);
                        else if (health==TcpHealth.State.STARTING) check(ui==HomeUiState.STARTING);
                        else if (health==TcpHealth.State.DEGRADED) check(ui==HomeUiState.DEGRADED);
                        else check(ui==HomeUiState.TRANSITION);
                    }
        HomeUiState[] states = HomeUiState.values();
        HomeUiState.Tone[] expected = {HomeUiState.Tone.ACTIVE, HomeUiState.Tone.PAUSED,
            HomeUiState.Tone.INFO, HomeUiState.Tone.INFO, HomeUiState.Tone.WARNING,
            HomeUiState.Tone.WARNING, HomeUiState.Tone.WARNING, HomeUiState.Tone.ERROR, HomeUiState.Tone.INFO};
        check(states.length == expected.length);
        for (int i=0; i<states.length; i++) check(states[i].tone()==expected[i]);
        for(HomeUiState state:states)
            for(boolean settled:new boolean[]{false,true})
                for(boolean loaded:new boolean[]{false,true})
                    for(boolean ads:new boolean[]{false,true})
                        for(boolean cyber:new boolean[]{false,true}) {
                            HomeUiState.Coverage coverage=state.coverage(settled,loaded,ads,cyber);
                            HomeUiState.Coverage want=!state.full()||!settled||!loaded?HomeUiState.Coverage.UNCONFIRMED:
                                    ads&&cyber?HomeUiState.Coverage.BOTH:ads||cyber?HomeUiState.Coverage.PARTIAL:HomeUiState.Coverage.NONE;
                            check(coverage==want);
                            // Weaker threats: never green, and never better than what is already said.
                            HomeUiState.Coverage weak=state.coverage(settled,loaded,ads,cyber,true);
                            check(weak==(want==HomeUiState.Coverage.BOTH?HomeUiState.Coverage.WEAKENED:want));
                            check(state.coverage(settled,loaded,ads,cyber,false)==want);
                            check(state.displayTone(weak)!=HomeUiState.Tone.ACTIVE);
                            if(weak==HomeUiState.Coverage.WEAKENED)check(state.displayTone(weak)==HomeUiState.Tone.WARNING);
                            HomeUiState.Tone wantTone=!state.full()?state.tone():
                                    want==HomeUiState.Coverage.BOTH?HomeUiState.Tone.ACTIVE:
                                    want==HomeUiState.Coverage.PARTIAL?HomeUiState.Tone.WARNING:
                                    want==HomeUiState.Coverage.NONE?HomeUiState.Tone.ERROR:HomeUiState.Tone.INFO;
                            check(state.displayTone(coverage)==wantTone);
                            check((state.displayTone(coverage)==HomeUiState.Tone.ACTIVE)==(state.full()&&settled&&loaded&&ads&&cyber));
                        }
        // A debug route alone cannot turn the product's coverage indicator green.
        for(boolean local:new boolean[]{false,true})
            for(boolean approved:new boolean[]{false,true})
                for(boolean observed:new boolean[]{false,true})
                    check(HomeUiState.securityCoverage(local,approved,observed)==(local||(approved&&observed)));
        check(!HomeUiState.securityCoverage(false,false,true));
        check(!HomeUiState.securityCoverage(false,true,false));
        check(HomeUiState.securityCoverage(false,true,true));
        System.out.println("Home UI state: "+checks+" assertions OK; tunnel and layer combinations");
    }
}
