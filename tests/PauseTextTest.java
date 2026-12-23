package fr.bloquepub.app;

import java.time.ZoneId;
import java.time.ZonedDateTime;

public final class PauseTextTest {
    private static int checks;
    private static void ok(boolean v){checks++;if(!v)throw new AssertionError("pause text assertion "+checks);}
    public static void main(String[] args){
        ZoneId paris=ZoneId.of("Europe/Paris");
        ZonedDateTime evening=ZonedDateTime.of(2026,12,22,21,30,0,0,paris),night=ZonedDateTime.of(2026,12,23,1,0,0,0,paris);
        ok(PauseText.untilMorning(evening)==(10*60+30)*60_000L);
        ok(PauseText.untilMorning(night)==7*3_600_000L);
        // Daylight-saving changes keep 8 a.m. on the clock.
        ok(PauseText.untilMorning(ZonedDateTime.of(2027,3,27,20,0,0,0,paris))==11*3_600_000L);
        ok(PauseText.untilMorning(ZonedDateTime.of(2026,10,24,20,0,0,0,paris))==13*3_600_000L);
        // Every reachable value is accepted by the persisted-pause guard.
        for(int minute=0;minute<1440;minute++)for(int day:new int[]{0,27,28,95})
            ok(AutoStart.validDuration(PauseText.untilMorning(ZonedDateTime.of(2027,1,1,0,0,59,0,paris).plusDays(day).plusMinutes(minute))));
        // The label follows the same limit as the computed hour.
        for(int hour=0;hour<24;hour++){
            ZonedDateTime at=ZonedDateTime.of(2027,1,10,hour,30,0,0,paris);
            boolean today=at.plus(java.time.Duration.ofMillis(PauseText.untilMorning(at))).toLocalDate().equals(at.toLocalDate());
            ok(today==PauseText.sameMorning(at));
        }
        ok(!AutoStart.validDuration(29*3_600_000L));ok(!AutoStart.validDuration(3_600_001));ok(!AutoStart.validDuration(-1));
        ok(PauseText.home(900_000,evening).equals("Reprise dans 15 minutes."));
        ok(PauseText.home(1,evening).equals("Reprise dans 1 minute."));
        ok(PauseText.home(PauseText.untilMorning(evening),evening).equals("Reprise demain à 8 h."));
        ok(PauseText.home(PauseText.untilMorning(night),night).equals("Reprise à 8 h."));
        ok(PauseText.clock(900_000,evening).equals("Reprise à 21 h 45."));
        System.out.println("PauseText: "+checks+" assertions OK");
    }
}
