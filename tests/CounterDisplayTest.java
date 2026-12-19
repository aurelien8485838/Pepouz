package fr.bloquepub.app;
import java.util.Locale;
public class CounterDisplayTest {
    private static void equal(String got,String expected){if(!got.equals(expected))throw new AssertionError(got+" != "+expected);}
    public static void main(String[] args){
        Locale fr=Locale.FRANCE;
        equal(CounterDisplay.exact(0,fr),"0");
        equal(CounterDisplay.exact(Long.MAX_VALUE,Locale.US),"9,223,372,036,854,775,807");
        equal(CounterDisplay.compact(999,fr),"999");
        equal(CounterDisplay.compact(1000,fr),"1 k");
        equal(CounterDisplay.compact(125499999,fr),"125,4 M");
        equal(CounterDisplay.compact(1259999999,fr),"1,25 Md");
        equal(CounterDisplay.compact(Long.MAX_VALUE,fr),"9,22 ×10¹⁸");
        System.out.println("Counter display: 7 assertions OK");
    }
}
