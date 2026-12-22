package fr.bloquepub.app;

/** Colours and expression of the approved "Visage" direction. Presentation only, never a protection claim. */
enum VisageLook {
    ACTIVE(R.color.visage_active_bg,R.color.visage_active_ink,R.color.visage_active_ring),
    LIMITED(R.color.visage_limited_bg,R.color.visage_limited_ink,R.color.visage_limited_ring),
    ERROR(R.color.visage_error_bg,R.color.visage_error_ink,R.color.visage_error_ring),
    PAUSED(R.color.visage_paused_bg,R.color.visage_paused_ink,R.color.visage_paused_ring),
    STARTING(R.color.visage_starting_bg,R.color.visage_starting_ink,R.color.visage_starting_ring),
    CHECK(R.color.visage_check_bg,R.color.visage_check_ink,R.color.visage_check_ring);
    final int bg,ink,ring;
    VisageLook(int bg,int ink,int ring){this.bg=bg;this.ink=ink;this.ring=ring;}
    static VisageLook of(HomeUiState state,HomeUiState.Coverage coverage){
        switch(state.displayTone(coverage)){
            case ACTIVE:return ACTIVE;
            case WARNING:return LIMITED;
            case ERROR:return ERROR;
            case PAUSED:return PAUSED;
            default:return state==HomeUiState.STARTING||state==HomeUiState.RECONNECTING?STARTING:CHECK;
        }
    }
}
