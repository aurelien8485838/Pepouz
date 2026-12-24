package fr.pepouz.app;
public final class TunnelRecoveryTest {
    private static int checks;
    private static void eq(long actual,long expected){if(actual!=expected)throw new AssertionError(actual+" != "+expected);checks++;}
    public static void main(String[] args){
        TunnelRecovery budget=new TunnelRecovery();
        eq(budget.nextDelay(false),1000);eq(budget.nextDelay(false),2000);
        for(int i=0;i<100;i++)eq(budget.nextDelay(false),0);
        budget.reset();eq(budget.nextDelay(true),0);eq(budget.nextDelay(false),1000);
        eq(budget.nextDelay(true),0);eq(budget.nextDelay(false),2000);eq(budget.nextDelay(false),0);
        budget.reset();eq(budget.nextDelay(false),1000);
        System.out.println(checks+" assertions de budget VPN OK");
    }
}
