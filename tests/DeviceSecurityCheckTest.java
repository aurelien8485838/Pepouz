package fr.bloquepub.app;
import java.time.LocalDate;
public final class DeviceSecurityCheckTest {
    private static int n;
    private static void check(boolean ok){n++;if(!ok)throw new AssertionError("Assertion "+n);}
    public static void main(String[] args){
        LocalDate today=LocalDate.of(2026,12,5);
        check(DeviceSecurityCheck.lock(true).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.lock(false).state==DeviceSecurityCheck.State.REVIEW);
        check(DeviceSecurityCheck.lock(null).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.observe(()->{throw new SecurityException("private");})==null);
        check(DeviceSecurityCheck.patch(today.toString(),today).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.patch(today.minusDays(90).toString(),today).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.patch(today.minusDays(91).toString(),today).state==DeviceSecurityCheck.State.REVIEW);
        for(String bad:new String[]{null,"","2026-02-30","2026-2-01","2026-12-06","2014-12-01","private.example","2026-12-05\n"}){
            var f=DeviceSecurityCheck.patch(bad,today);check(f.state==DeviceSecurityCheck.State.UNKNOWN);check(!f.detail.contains("private.example"));
        }
        check(DeviceSecurityCheck.patch("2026-12-05",null).state==DeviceSecurityCheck.State.UNKNOWN);
        for(int code:new int[]{0,1,2,4})check(DeviceSecurityCheck.encryption(code).state==DeviceSecurityCheck.State.REVIEW);
        for(int code:new int[]{3,5})check(DeviceSecurityCheck.encryption(code).state==DeviceSecurityCheck.State.OBSERVED);
        for(Integer code:new Integer[]{null,-1,6,Integer.MAX_VALUE})check(DeviceSecurityCheck.encryption(code).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.encryption(4).detail.contains("Ajoutez un code"));
        check(DeviceSecurityCheck.administrators(true).state==DeviceSecurityCheck.State.REVIEW);
        check(DeviceSecurityCheck.administrators(false).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.administrators(null).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.administrators(true).detail.contains("normal"));
        check(DeviceSecurityCheck.accessibility(0).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.accessibility(2).state==DeviceSecurityCheck.State.REVIEW);
        check(DeviceSecurityCheck.accessibility(2).detail.contains("aident"));
        check(DeviceSecurityCheck.accessibility(null).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.accessibility(-1).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.usbDebugging(0).state==DeviceSecurityCheck.State.OBSERVED);
        check(DeviceSecurityCheck.usbDebugging(1).state==DeviceSecurityCheck.State.REVIEW);
        check(DeviceSecurityCheck.usbDebugging(null).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.usbDebugging(-1).state==DeviceSecurityCheck.State.UNKNOWN);
        check(DeviceSecurityCheck.usbDebugging(2).state==DeviceSecurityCheck.State.UNKNOWN);
        System.out.println("DeviceSecurityCheckTest OK: "+n+" assertions");
    }
}
