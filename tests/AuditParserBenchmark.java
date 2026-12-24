package fr.pepouz.app;
import java.io.*;
import java.util.Locale;
/** Host-only comparison of frozen lot-4 parser and block parser. */
public final class AuditParserBenchmark {
    public static void main(String[] args)throws Exception{
        File f=new File(args[0]); boolean old=args[1].equals("old");
        for(int i=0;i<5;i++){
            long start=System.nanoTime(); int deny,allow;
            if(old){ReferenceRuleParser.Parsed p=ReferenceRuleParser.parseBoth(new FileInputStream(f));deny=p.deny.size();allow=p.allow.size();}
            else {RuleParser.Parsed p=RuleParser.parseBoth(new FileInputStream(f));deny=p.deny.size();allow=p.allow.size();}
            if(deny!=198577||allow!=11)throw new AssertionError("counts");
            System.out.printf(Locale.ROOT,"%s run=%d ms=%.3f%n",args[1],i+1,(System.nanoTime()-start)/1e6);
        }
    }
}
