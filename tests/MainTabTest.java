package fr.bloquepub.app;

public final class MainTabTest {
    private static int checks;
    private static void check(boolean condition){checks++;if(!condition)throw new AssertionError("navigation assertion "+checks);}
    public static void main(String[] args){
        check(MainTab.values().length==4);
        check(MainTab.restore(null)==MainTab.HOME);
        for(String invalid:new String[]{"", "home", "UNKNOWN", "999", " Accueil "})check(MainTab.restore(invalid)==MainTab.HOME);
        MainTab[] expected={MainTab.HOME,MainTab.PROTECTION,MainTab.ACTIVITY,MainTab.SETTINGS};
        for(int i=0;i<expected.length;i++){
            MainTab tab=MainTab.values()[i];check(tab==expected[i]);check(MainTab.restore(tab.name())==tab);
            check(tab.backTarget()==(tab==MainTab.HOME?null:tab==MainTab.PROTECTION?MainTab.SETTINGS:MainTab.HOME));
            check(tab.primary()==(tab==MainTab.PROTECTION?MainTab.SETTINGS:tab));
        }
        System.out.println("MainTab: "+checks+" assertions OK");
    }
}
