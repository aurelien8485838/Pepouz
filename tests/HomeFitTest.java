package fr.pepouz.app;

/** Every phone, text size and message length: Home stays whole, and the words stay as large as the room allows. */
public final class HomeFitTest {
    static void ok(boolean value,String what){if(!value)throw new AssertionError(what);}
    public static void main(String[] args){
        HomeFit f=HomeFit.of(1000,400,132,40,s->Math.round(300*s));ok(f.scale==1f&&f.face==400,"room for everything");
        f=HomeFit.of(500,400,132,40,s->Math.round(300*s));ok(f.scale==1f&&f.face==200,"the face gives way first");
        f=HomeFit.of(432,400,132,40,s->Math.round(300*s));ok(f.scale==1f&&f.face==132,"exact limit");
        f=HomeFit.of(431,400,132,40,s->Math.round(300*s));ok(f.scale<1f&&f.scale>0.94f&&f.face>=132,"then the words, one step");
        f=HomeFit.of(260,400,132,40,s->Math.round(300*s));ok(Math.abs(f.scale-0.7f)<0.001&&f.face==50,"a small face with readable words");
        f=HomeFit.of(230,400,132,40,s->Math.round(300*s));ok(Math.abs(f.scale-0.7f)<0.001&&f.face==0,"no crumb of a face");
        f=HomeFit.of(180,400,132,40,s->Math.round(300*s));ok(f.scale<0.7f&&f.scale>=0.55f&&f.face==0,"very large text");
        f=HomeFit.of(10,400,132,40,s->Math.round(300*s));ok(Math.abs(f.scale-0.4f)<0.001&&f.face==0,"last resort");
        f=HomeFit.of(400,90,132,40,s->Math.round(300*s));ok(f.scale==1f&&f.face==90,"a narrow screen wants less than the expressive size");
        for(int room=130;room<1200;room+=7)for(int words=60;words<320;words+=13){
            int natural=words;HomeFit g=HomeFit.of(room,400,132,40,s->Math.round(natural*s));
            ok(g.face>=0&&g.face<=400&&g.face+Math.round(natural*g.scale)<=room,"never taller than the page "+room+" "+words);
        }
        System.out.println("HomeFit tests: OK");
    }
}
