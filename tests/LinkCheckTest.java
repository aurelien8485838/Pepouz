package fr.bloquepub.app;

import fr.bloquepub.app.LinkCheck.*;

/** Received links are hostile text: every case here is a real trick or an ordinary message. */
public final class LinkCheckTest {
    private static int checks;
    private static void need(boolean ok,String what){checks++;if(!ok)throw new AssertionError(what);}
    private static void leads(String text,String host,Sign... signs){
        Link l=LinkCheck.read(text);need(l!=null,"link expected: "+text);
        need(host.equals(l.host),text+" -> "+l.host);
        need(l.signs.equals(new java.util.HashSet<>(java.util.Arrays.asList(signs))),text+" -> "+l.signs);
    }
    private static void none(String text){need(LinkCheck.read(text)==null,"no link expected: "+text);}
    /** Minimal answer: code, then one A record when an address is given. */
    private static byte[] answer(byte[] q,int code,int... ip){
        byte[] r=java.util.Arrays.copyOf(q,q.length+(ip.length==0?0:16));r[2]=(byte)0x81;r[3]=(byte)(0x80|code);
        if(ip.length!=0){r[7]=1;int p=q.length;for(int b:new int[]{192,12,0,1,0,1,0,0,0,60,0,4,ip[0],ip[1],ip[2],ip[3]})r[p++]=(byte)b;}
        return r;
    }
    private static Verdict verdict(String text,byte[][] script)throws Exception{
        int[] n={0};
        return LinkCheck.verdict(LinkCheck.read(text),(url,q,b)->{
            need(url.equals(n[0]==0?"https://security.cloudflare-dns.com/dns-query":"https://doh.cleanbrowsing.org/doh/security-filter/"),"fixed route "+url);
            byte[] s=script[n[0]++];if(s==null)throw new java.io.IOException("down");
            return answer(q,s[0],s.length==1?new int[0]:new int[]{s[1],s[2],s[3],s[4]});
        });
    }
    public static void main(String[] args)throws Exception{
        leads("https://www.exemple.fr/page?x=1","www.exemple.fr");
        leads("Votre colis est bloqué : https://colis-suivi.top/a. Merci","colis-suivi.top");
        leads("Voir (HTTPS://Exemple.FR).","exemple.fr");
        leads("http://exemple.fr","exemple.fr",Sign.PLAIN);
        leads("exemple.fr","exemple.fr");leads("Allez sur www.exemple.fr, puis payez","www.exemple.fr");
        leads("https://exemple.fr:8443/","exemple.fr");
        leads("https://a.fr et https://b.fr","a.fr",Sign.MANY);leads("https://a.fr/1 https://a.fr/2","a.fr");
        // Several links glued together, and a bare name before the real address.
        leads("https://a.fr/https://b.fr","a.fr",Sign.MANY);leads("laposte.fr vous écrit https://piege.top","piege.top");
        // What a browser really opens.
        leads("https://ameli.fr@piege.top/x","piege.top",Sign.DISGUISED);
        leads("https://ameli.fr:80@piege.top","piege.top",Sign.DISGUISED);
        leads("https://piege.top\\@ameli.fr","piege.top");leads("https:\\\\x.fr https://piege.top","piege.top");
        leads("https://192.168.1.4/login","192.168.1.4",Sign.NUMERIC);leads("http://3232235777","3232235777",Sign.NUMERIC,Sign.PLAIN);
        leads("https://0xc0.0xa8.1.1/","0xc0.0xa8.1.1",Sign.NUMERIC);leads("https://[2001:db8::1]/","[2001:db8::1]",Sign.NUMERIC);
        leads("https://exem%70le.fr/","exem%70le.fr",Sign.ODD);
        leads("https://аmeli.fr","xn--meli-43d.fr",Sign.LETTERS);
        leads("https://bit.ly/abc","bit.ly",Sign.SHORTENED);leads("bit.ly/abc","bit.ly",Sign.SHORTENED);
        // Borrowed names, and their real homes.
        leads("https://ameli-remboursement.info","ameli-remboursement.info",Sign.BRAND);
        leads("https://www.ameli.fr.dossier.top","www.ameli.fr.dossier.top",Sign.BRAND);
        leads("https://la-poste-colis.com","la-poste-colis.com",Sign.BRAND);
        need("ameli.fr".equals(LinkCheck.read("https://ameli-carte.fr").brand),"official home named");
        for(String ok:new String[]{"assure.ameli.fr","www.impots.gouv.fr","cfspart.impots.gouv.fr","www.laposte.fr","colissimo.entreprise.laposte.fr","www.labanquepostale.fr","www.credit-agricole.fr","amelie-photo.fr","www.paypal.com","cameli.fr"})leads("https://"+ok,ok);
        // Ordinary text is not a link.
        for(String text:new String[]{"","   ","Bonjour","C’est terminé.Merci","Total 12.50 euros","contact@exemple.fr","http://","https://///","v1.2.3","a.b"})none(text);
        none(null);
        leads("x".repeat(3900)+" https://exemple.fr","exemple.fr");none("x".repeat(5000)+" https://exemple.fr");
        need(LinkCheck.read("https://"+"a".repeat(300)+".fr").signs.contains(Sign.ODD),"oversized name");
        // Any text at all must give an answer, never a crash.
        java.util.Random random=new java.util.Random(98);String pool="htps:/\\@.[]%-аé0x1fr com\u200b?#";
        for(int i=0;i<20000;i++){StringBuilder b=new StringBuilder(i%2==0?"https://":"");for(int j=random.nextInt(24);j>0;j--)b.append(pool.charAt(random.nextInt(pool.length())));
            Link l=LinkCheck.read(b.toString());if(l!=null){need(!l.host.isEmpty(),"host");if(l.named)Net.addressQuery(l.host);}}
        byte[] site={0,93,(byte)184,12,3},zero={0,0,0,0,0},absent={3},fail={2};
        need(verdict("https://x.fr",new byte[][]{zero})==Verdict.DANGER,"blocked by the first service");
        need(verdict("https://x.fr",new byte[][]{site,absent})==Verdict.DANGER,"blocked by the second service");
        need(verdict("https://x.fr",new byte[][]{site,site})==Verdict.CLEAR,"nothing known");
        need(verdict("https://x.fr",new byte[][]{site,null})==Verdict.CLEAR,"one answer is enough");
        need(verdict("https://x.fr",new byte[][]{null,site})==Verdict.CLEAR,"second answer only");
        need(verdict("https://x.fr",new byte[][]{absent})==Verdict.ABSENT,"no such site");
        need(verdict("https://x.fr",new byte[][]{null,absent})==Verdict.UNAVAILABLE,"a lone refusal proves nothing");
        need(verdict("https://x.fr",new byte[][]{null,null})==Verdict.UNAVAILABLE,"no connection");
        need(verdict("https://x.fr",new byte[][]{fail,null})==Verdict.UNAVAILABLE,"no usable answer");
        need(verdict("https://ameli-carte.fr",new byte[][]{site,site})==Verdict.SUSPECT,"borrowed name");
        need(verdict("https://ameli-carte.fr",new byte[][]{null,null})==Verdict.SUSPECT,"the warning stays without connection");
        need(verdict("https://ameli-carte.fr",new byte[][]{zero})==Verdict.DANGER,"danger comes first");
        need(verdict("https://10.0.0.1",new byte[][]{})==Verdict.SUSPECT,"numeric address never asked");
        System.out.println("LinkCheck: "+checks+" checks OK");
    }
}
