package fr.bloquepub.app;

/** Stable destination names, independent of display labels and Android lifecycle. */
enum MainTab {
    HOME, PROTECTION, ACTIVITY, SETTINGS;
    static MainTab restore(String saved){
        if(saved!=null)for(MainTab tab:values())if(tab.name().equals(saved))return tab;
        return HOME;
    }
    /** Three primary destinations; protection remains nested under settings. */
    MainTab primary(){return this==PROTECTION?SETTINGS:this;}
    MainTab backTarget(){return this==HOME?null:this==PROTECTION?SETTINGS:HOME;}
}
