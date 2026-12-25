package fr.pepouz.app;

/** Shares the height of Home between the face and the words, so that the page is always whole and never scrolls. */
final class HomeFit {
    interface Words { int height(float scale); }
    static final float READABLE=0.7f,SMALLEST=0.4f,STEP=0.05f;
    final float scale;final int face;
    private HomeFit(float scale,int face){this.scale=scale;this.face=face;}
    /**
     * The face gives way first, down to a still expressive size. Then the words shrink a little, then the face
     * again until it leaves, and only then the words further: very large text on a very small screen.
     */
    static HomeFit of(int room,int wanted,int expressive,int visible,Words words){
        for(int i=0;;i++){
            float scale=1f-i*STEP;if(scale<READABLE-0.001f)break;
            int left=room-words.height(scale);
            if(left>=Math.min(wanted,expressive))return new HomeFit(scale,Math.min(wanted,left));
        }
        for(int i=0;;i++){
            float scale=READABLE-i*STEP;if(scale<SMALLEST-0.001f)break;
            int left=room-words.height(scale);
            if(left>=0)return new HomeFit(scale,left<visible?0:Math.min(wanted,left));
        }
        return new HomeFit(SMALLEST,0);
    }
}
