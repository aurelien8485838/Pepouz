package fr.bloquepub.app;

import java.util.*;

public final class AppExclusionNameTest {
    private static void ok(boolean v,String why){if(!v)throw new AssertionError(why);}
    public static void main(String[] args){
        Map<String,String> visible=new HashMap<>();
        visible.put("a.bank","Banque");visible.put("a.photos","Photos");visible.put("b.photos","Photos");visible.put("a.odd","Notes (a.odd)");
        AppExclusionList list=AppExclusionList.build(visible,new HashSet<>(Collections.singleton("gone.app")),"own","Application introuvable");
        Map<String,String> names=new HashMap<>();
        for(int i=0;i<list.packages.length;i++)names.put(list.packages[i],list.name(i));
        ok(names.get("a.bank").equals("Banque"),"short name");
        ok(names.get("a.photos").equals("Photos (a.photos)")&&names.get("b.photos").equals("Photos (b.photos)"),"identical names stay distinct");
        ok(names.get("gone.app").contains("introuvable"),"a hidden exclusion stays editable");
        ok(names.get("a.odd").equals("Notes (a.odd)"),"only the added suffix is removed");
        System.out.println("AppExclusionName: 4 assertions OK");
    }
}
