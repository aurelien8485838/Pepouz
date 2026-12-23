package fr.bloquepub.app;

import java.time.Duration;
import java.time.ZonedDateTime;

/** Plain wording and local-time arithmetic of a pause. No Android dependency. */
final class PauseText {
    private PauseText(){}
    /** Late in the night, the next 8 a.m. is today: the button must not say "tomorrow". */
    static boolean sameMorning(ZonedDateTime now){return now.getHour()<5;}
    /** Next 8 a.m.: tomorrow, or this morning when the night has already begun. */
    static long untilMorning(ZonedDateTime now){
        ZonedDateTime morning=now.toLocalDate().plusDays(sameMorning(now)?0:1).atTime(8,0).atZone(now.getZone());
        return Duration.between(now,morning).toMillis();
    }
    static String home(long remaining,ZonedDateTime now){
        if(remaining>90*60_000L)return clock(remaining,now);
        long minutes=Math.max(1,(remaining+59_999L)/60_000L);
        return "Reprise dans "+minutes+(minutes==1?" minute.":" minutes.");
    }
    /** A notification is not redrawn every minute: it gives the hour, which stays true. */
    static String clock(long remaining,ZonedDateTime now){
        ZonedDateTime end=now.plus(Duration.ofMillis(Math.max(0,remaining))).plusSeconds(30);
        boolean tomorrow=!end.toLocalDate().equals(now.toLocalDate());
        String minutes=end.getMinute()==0?"":String.format(java.util.Locale.ROOT," %02d",end.getMinute());
        return "Reprise "+(tomorrow?"demain ":"")+"à "+end.getHour()+" h"+minutes+".";
    }
}
