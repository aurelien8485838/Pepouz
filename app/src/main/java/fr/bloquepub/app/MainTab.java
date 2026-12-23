package fr.bloquepub.app;

/** Stable destination names, independent of display labels and Android lifecycle. */
enum MainTab {
    HOME, ACTIVITY, SETTINGS, SITES, APPS, SECURITY, PERMISSIONS, HELP, BATTERY, SUPPORT, ABOUT, DATA, LIMITS, SOURCES, NOTICES, EXCEPTIONS, HOW;
    static MainTab restore(String saved){
        if(saved!=null)for(MainTab tab:values())if(tab.name().equals(saved))return tab;
        return HOME;
    }
    /** Three primary destinations; every other page is nested under Settings. */
    MainTab primary(){return this==HOME||this==ACTIVITY?this:SETTINGS;}
    MainTab backTarget(){
        switch(this){
            case HOME:return null;
            case ACTIVITY:case SETTINGS:return HOME;
            case SITES:case APPS:return EXCEPTIONS;
            case PERMISSIONS:return SECURITY;
            case BATTERY:return HELP;
            case DATA:case LIMITS:case SOURCES:return ABOUT;
            case NOTICES:return SOURCES;
            default:return SETTINGS;
        }
    }
}
