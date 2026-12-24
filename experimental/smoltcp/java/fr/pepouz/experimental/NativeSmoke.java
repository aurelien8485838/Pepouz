package fr.pepouz.experimental;
public final class NativeSmoke {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        check(NativeTcp.selfTest(4)==0);check(NativeTcp.selfTest(6)==0);check(NativeTcp.selfTest(5)==-1);
        check(NativeTcp.start(4,123)==0);try{check(NativeTcp.start(4,1)==-1);check(NativeTcp.state()==0);check(NativeTcp.offer(new byte[1501])==-1);for(int i=0;i<16;i++)check(NativeTcp.offer(new byte[20])==1);check(NativeTcp.offer(new byte[20])==0);check(NativeTcp.poll(10)==0);check(NativeTcp.poll(9)==-1);check(NativeTcp.take()!=null);check(NativeTcp.read()!=null);check(NativeTcp.write(new byte[10])==0);check(NativeTcp.abort()==0);}finally{check(NativeTcp.stop()==0);}
        check(NativeTcp.poll(11)==-1);System.out.println("JNI smoke OK");
    }
}
