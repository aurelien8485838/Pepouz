package fr.pepouz.app;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;

public final class DomainHeuristicEvaluationTest {
    private static int checks;
    private static void check(boolean ok) { checks++; if(!ok) throw new AssertionError("Evaluation assertion "+checks); }
    private static DomainHeuristicEvaluation.Summary eval(String data) throws IOException {
        return DomainHeuristicEvaluation.evaluate(new StringReader(data));
    }
    private static void reject(String data) {
        try { eval(data); throw new AssertionError("Invalid corpus accepted"); }
        catch(IOException expected) { checks++; }
    }
    public static void main(String[] args) throws IOException {
        // Both classes deliberately contain ordinary and digit-heavy names.
        String data="benign\tordinary.example\r\nmalicious\tother.example\n"
                +"benign\t123456789012.example\nmalicious\t987654321098.example";
        DomainHeuristicEvaluation.Summary summary=eval(data);
        for(int category=0;category<2;category++) {
            check(summary.total(category)==2);
            for(int mask=0;mask<=DomainHeuristics.ALL_SIGNALS;mask++)
                check(summary.count(category,mask)==((mask==0||mask==DomainHeuristics.DIGIT_HEAVY)?1:0));
        }
        StringWriter buffer=new StringWriter(); summary.print(new PrintWriter(buffer));
        check(buffer.toString().startsWith("mask\tbenign\tmalicious\n"));
        check(buffer.toString().contains("total\t2\t2"));
        check(!buffer.toString().contains("example"));
        check(buffer.toString().split("\n").length==34);
        reject(""); reject("benign\tone.example\n"); reject("malicious\tone.example\n");
        reject(data+"\nbenign\tORDINARY.example.");
        reject(data+"\nmalicious\tordinary.example");
        reject(data+"\nunknown\tnew.example");
        reject(data+"\nbenign new.example");
        reject(data+"\nbenign\tbad.example\tother");
        reject(data+"\nbenign\tbad..example");
        reject(data+"\nbenign\t"+"a".repeat(266));
        reject(data+"\n\n");
        reject(data+"\nbenign\tüber.example");
        DomainHeuristicEvaluation.Inventory inventory=DomainHeuristicEvaluation.inventory(new StringReader("ordinary.example\r\n123456789012.example"));
        check(inventory.total==2);check(inventory.counts[0]==1);check(inventory.counts[DomainHeuristics.DIGIT_HEAVY]==1);
        StringWriter aggregate=new StringWriter();inventory.print(new PrintWriter(aggregate));
        check(aggregate.toString().startsWith("mask\tlisted\n"));check(aggregate.toString().contains("total\t2\n"));check(!aggregate.toString().contains("example"));
        for(String invalid:new String[]{"", "bad..example", "example\nEXAMPLE.", "benign\texample", "a".repeat(266)}){
            try{DomainHeuristicEvaluation.inventory(new StringReader(invalid));throw new AssertionError("Invalid inventory accepted");}catch(IOException expected){checks++;}
        }
        String train="benign\tordinary.example\nmalicious\tother.example";
        String test="benign\tclean.test\nmalicious\tbad.test";
        check(DomainHeuristicEvaluation.holdout(new StringReader(train),new StringReader(test)).total(0)==1);
        for(String overlap:new String[]{"ORDINARY.example.","sub.ordinary.example","example","other.example"}) {
            try {
                DomainHeuristicEvaluation.holdout(new StringReader(train),new StringReader("benign\t"+overlap+"\nmalicious\tbad.test"));
                throw new AssertionError("Holdout leakage accepted");
            } catch(IOException expected) { checks++; }
        }
        check(DomainHeuristicEvaluation.holdout(new StringReader(train),new StringReader("benign\tsibling.example\nmalicious\tbad.test")).total(1)==1);
        String groupedTrain="benign\tg1\tordinary.example\nmalicious\tg2\tother.example";
        String groupedTest="benign\tg3\tclean.test\nmalicious\tg4\tbad.test";
        check(DomainHeuristicEvaluation.groupedHoldout(new StringReader(groupedTrain),new StringReader(groupedTest)).total(0)==1);
        for(String invalid:new String[]{
                "benign\tg1\tclean.test\nmalicious\tg4\tbad.test",
                "benign\tg3\tclean.test\nmalicious\tg3\tbad.test",
                "benign\tg3\tORDINARY.example.\nmalicious\tg4\tbad.test",
                "benign\tg3\tsub.ordinary.example\nmalicious\tg4\tbad.test",
                "benign\tG3\tclean.test\nmalicious\tg4\tbad.test",
                "benign\t\tclean.test\nmalicious\tg4\tbad.test",
                "benign\tg3\tclean.test\nmalicious\tg4\tCLEAN.test.",
                "benign\tg3\tclean.test",
                "benign\t"+"a".repeat(65)+"\tclean.test\nmalicious\tg4\tbad.test"}) {
            try {
                DomainHeuristicEvaluation.groupedHoldout(new StringReader(groupedTrain),new StringReader(invalid));
                throw new AssertionError("Invalid grouped holdout accepted");
            } catch(IOException expected) { checks++; }
        }
        for(String related:new String[]{
                "benign\tg3\tclean.test\nmalicious\tg4\tsub.clean.test",
                "malicious\tg4\tSUB.clean.test.\nbenign\tg3\tclean.test"}) {
            for(boolean inTraining:new boolean[]{false,true}) {
                try {
                    DomainHeuristicEvaluation.groupedHoldout(new StringReader(inTraining?related:groupedTrain),new StringReader(inTraining?groupedTrain:related));
                    throw new AssertionError("Related domains within split accepted");
                } catch(IOException expected) { checks++; }
            }
        }
        StringWriter groupedOutput=new StringWriter();
        DomainHeuristicEvaluation.groupedHoldout(new StringReader(groupedTrain),new StringReader(groupedTest)).print(new PrintWriter(groupedOutput));
        check(!groupedOutput.toString().contains("g3")&&!groupedOutput.toString().contains("clean.test"));
        System.out.println("DomainHeuristicEvaluation: "+checks+" assertions OK (host aggregate only)");
    }
}
