package fr.bloquepub.app;

public final class MainTabTest {
    private static int checks;
    private static void check(boolean condition){checks++;if(!condition)throw new AssertionError("navigation assertion "+checks);}
    public static void main(String[] args){
        check(MainTab.values().length==17);
        check(MainTab.restore(null)==MainTab.HOME);
        for(String invalid:new String[]{"", "home", "UNKNOWN", "999", " Accueil "})check(MainTab.restore(invalid)==MainTab.HOME);
        for(MainTab tab:MainTab.values()){
            check(MainTab.restore(tab.name())==tab);
            boolean main=tab==MainTab.HOME||tab==MainTab.ACTIVITY||tab==MainTab.SETTINGS;
            check(tab.primary()==(main?tab:MainTab.SETTINGS));
            // Back always reaches Home, in at most three steps (four for the technical notices), without a loop.
            MainTab at=tab;int steps=0;while(at.backTarget()!=null){at=at.backTarget();check(++steps<=(tab==MainTab.NOTICES?4:3));}
            check(at==MainTab.HOME);
        }
        // A page removed by an update must not strand the restored screen.
        check(MainTab.restore("PROTECTION")==MainTab.HOME);
        check(MainTab.PERMISSIONS.backTarget()==MainTab.SECURITY);check(MainTab.BATTERY.backTarget()==MainTab.HELP);
        check(MainTab.DATA.backTarget()==MainTab.ABOUT);check(MainTab.LIMITS.backTarget()==MainTab.ABOUT);check(MainTab.SOURCES.backTarget()==MainTab.ABOUT);check(MainTab.HOW.backTarget()==MainTab.SETTINGS);check(MainTab.EXCEPTIONS.backTarget()==MainTab.SETTINGS);check(MainTab.SITES.backTarget()==MainTab.EXCEPTIONS);check(MainTab.APPS.backTarget()==MainTab.EXCEPTIONS);check(MainTab.restore("LINK")==MainTab.HOME);check(MainTab.NOTICES.backTarget()==MainTab.SOURCES);
        System.out.println("MainTab: "+checks+" assertions OK");
    }
}
