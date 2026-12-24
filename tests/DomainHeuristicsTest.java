package fr.pepouz.app;

import java.util.Locale;
import java.util.Random;

public final class DomainHeuristicsTest {
    private static int checks;
    private static void eq(int expected, int actual) {
        checks++;
        if (expected != actual) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
    public static void main(String[] args) {
        eq(0, DomainHeuristics.signals("example.com"));
        eq(0, DomainHeuristics.signals("LOGIN.SECURE.EXAMPLE."));
        eq(8, DomainHeuristics.signals("xn--bcher-kva.example"));
        eq(2, DomainHeuristics.signals("123456789012.example"));
        eq(1, DomainHeuristics.signals("a".repeat(32)+".example"));
        eq(4, DomainHeuristics.signals("a.b.c.d.e.example"));
        eq(16, DomainHeuristics.signals("a-b-c-d-e.example"));
        eq(3, DomainHeuristics.signals("1".repeat(32)+".example"));
        for(String invalid:new String[]{null,"",".","..","a..b","-a.example","a-.example","a_1.example","é.example","a\u0000.example","a.example..","a".repeat(64)+".example","a".repeat(255)}) eq(-1,DomainHeuristics.signals(invalid));
        String max = "a".repeat(63)+"."+"b".repeat(63)+"."+"c".repeat(63)+"."+"d".repeat(61);
        eq(1,DomainHeuristics.signals(max));
        eq(1,DomainHeuristics.signals(max+"."));
        eq(-1,DomainHeuristics.signals(max+"d"));
        Random r=new Random(511);
        for(int i=0;i<10000;i++) {
            StringBuilder n=new StringBuilder();
            int count=1+r.nextInt(7);
            for(int j=0;j<count;j++) {
                if(j>0)n.append('.');
                n.append('a');
                int len=r.nextInt(40);
                for(int k=0;k<len;k++)n.append("abcdefghijklmnopqrstuvwxyz0123456789-".charAt(r.nextInt(37)));
                n.append('z');
            }
            String s=n.toString(); int result=DomainHeuristics.signals(s);
            eq(result,DomainHeuristics.signals(s.toUpperCase(Locale.ROOT)));
            eq(result,DomainHeuristics.signals(s+"."));
            eq(result,DomainHeuristics.signals(s));
            eq(-1,DomainHeuristics.signals(s+"/"));
        }
        System.out.println("DomainHeuristics: "+checks+" assertions OK (synthetic only; no accuracy claim)");
    }
}
