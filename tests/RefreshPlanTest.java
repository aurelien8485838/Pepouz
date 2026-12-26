package fr.pepouz.app;
import static fr.pepouz.app.RefreshPlan.*;

public final class RefreshPlanTest {
    private static int assertions;
    private static void ok(boolean v){assertions++;if(!v)throw new AssertionError("refresh plan "+assertions);}
    public static void main(String[] args){
        ok(FILTER==11&&APK==12&&MANUAL==13&&FILTER_NOW==14&&SECURITY==15);
        ok(FILTER_PERIOD_MS==6*3600000L&&SECURITY_PERIOD_MS==FILTER_PERIOD_MS&&APK_PERIOD_MS==24*3600000L);
        for(int id:new int[]{FILTER,APK,MANUAL,FILTER_NOW,SECURITY,0,16,-1}){
            ok(known(id)==(id==FILTER||id==APK||id==MANUAL||id==FILTER_NOW||id==SECURITY));
            ok(checksApp(id)==(id==APK||id==MANUAL));
            boolean filters=id==FILTER||id==FILTER_NOW||id==MANUAL;
            ok(checksSigned(id)==(filters||id==SECURITY));
            ok(fetchFilters(id,0,100)==filters);
            ok(fetchFilters(id,100,99)==filters); // wall clock rollback must not suppress maintenance
            ok(fetchFilters(id,100,100)==(id==MANUAL));
            ok(fetchFilters(id,100,100+COALESCE_MS-1)==(id==MANUAL));
            ok(fetchFilters(id,100,100+COALESCE_MS)==filters);
        }
        long now=2*FILTER_PERIOD_MS,far=now+EXPIRY_MARGIN_MS+1;
        for(boolean s:new boolean[]{false,true})for(boolean a:new boolean[]{false,true})
            for(long sl:new long[]{-1,0,now,now+1})for(long al:new long[]{-1,0,now,now+1})
                ok(initialSignedDue(s,sl,a,al,now)==((s&&(sl<=0||sl>now))||(a&&(al<=0||al>now))));
        ok(startupSignedDue(false,0,true,0,now));
        ok(!startupSignedDue(false,0,true,now,now));
        ok(!startupSignedDue(false,0,true,now-FILTER_PERIOD_MS+1,now));
        ok(startupSignedDue(false,0,true,now-FILTER_PERIOD_MS,now));
        ok(startupSignedDue(false,0,true,now+1,now));
        ok(startupSignedDue(true,now-FILTER_PERIOD_MS,true,now,now));
        ok(startupSignedDue(true,now-SECURITY_PERIOD_MS,true,now,now));
        ok(!startupSignedDue(true,now-SECURITY_PERIOD_MS+1,true,now,now));
        ok(!startupSignedDue(false,now-SECURITY_PERIOD_MS,true,now-FILTER_PERIOD_MS+1,now));
        ok(startupLegacyDue(0,now));
        ok(startupLegacyDue(now+1,now));
        ok(startupLegacyDue(now-FILTER_PERIOD_MS,now));
        ok(!startupLegacyDue(now-FILTER_PERIOD_MS+1,now));
        ok(!startupSignedDue(false,0,false,0,now));
        ok(signedDue(true,now,now,far));
        ok(signedDue(false,0,now,far));
        ok(signedDue(false,-1,now,far));
        ok(signedDue(false,now+1,now,far));
        ok(!signedDue(false,now,now,far));
        ok(!signedDue(false,now-COALESCE_MS+1,now,far));
        ok(signedDue(false,now-COALESCE_MS,now,far));
        ok(signedDue(false,now,now,0));
        ok(signedDue(false,now,now,now));
        ok(signedDue(false,now,now,now-1));
        ok(signedDue(false,now,now,now+COALESCE_MS));
        ok(signedDue(false,now,now,now+COALESCE_MS+1));
        ok(signedDue(false,now,now,now+FILTER_PERIOD_MS));
        ok(signedDue(false,now,now,now+EXPIRY_MARGIN_MS));
        ok(!signedDue(false,now,now,now+EXPIRY_MARGIN_MS+1));
        ok(signedDue(false,now,now,now+1));
        ok(signedDue(false,0,-1,Long.MAX_VALUE));
        ok(signedDue(false,Long.MAX_VALUE-2,Long.MAX_VALUE-2,Long.MAX_VALUE));
        ok(confirmedCheck(10,3,3,10)==10);
        ok(confirmedCheck(10,3,3,11)==10);
        ok(confirmedCheck(10,2,3,11)==0);
        ok(confirmedCheck(10,3,4,11)==0);
        ok(confirmedCheck(10,3,3,9)==0);
        ok(confirmedCheck(0,3,3,11)==0);
        ok(confirmedCheck(10,0,0,11)==0);
        System.out.println("RefreshPlan: "+assertions+" assertions OK");
    }
}
