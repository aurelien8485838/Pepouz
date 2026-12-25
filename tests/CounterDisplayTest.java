package fr.pepouz.app;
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
        // Each change of unit, on both sides; never rounded up.
        equal(CounterDisplay.compact(9999,fr),"9,99 k");equal(CounterDisplay.compact(10000,fr),"10 k");equal(CounterDisplay.compact(999999,fr),"999,9 k");
        equal(CounterDisplay.compact(1000000,fr),"1 M");equal(CounterDisplay.compact(999999999L,fr),"999,9 M");equal(CounterDisplay.compact(1000000000L,fr),"1 Md");
        equal(CounterDisplay.compact(1000000000000L,fr),"1 ×10¹²");equal(CounterDisplay.compact(1000000000000000L,fr),"1 ×10¹⁵");
        System.out.println("Counter display: 15 assertions OK");
    }
}
