package fr.bloquepub.app;

import java.io.IOException;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** "Ce lien est-il sûr ?": reads one received link without ever opening it. Only the site name is looked up,
 * over the fixed encrypted routes, on an explicit gesture. No history, no platform dependency.
 * No outcome means "safe": the best answer is that nothing is known against the site. */
final class LinkCheck {
    private LinkCheck(){}
    enum Verdict {DANGER, SUSPECT, CLEAR, ABSENT, UNAVAILABLE}
    /** Facts written in the link itself. The first group is worth a warning, the second is only mentioned. */
    enum Sign {
        BRAND(true), DISGUISED(true), NUMERIC(true), LETTERS(true), ODD(true), SHORTENED(true), PLAIN(false), MANY(false), TRACKING(false);
        final boolean warns;
        Sign(boolean warns){this.warns=warns;}
    }
    static final class Link {
        final String host,brand;
        /** False for a numeric or unreadable address: nothing can be asked about it. */
        final boolean named;
        final Set<Sign> signs;
        private Link(String host,String brand,boolean named,Set<Sign> signs){this.host=host;this.brand=brand;this.named=named;this.signs=signs;}
        boolean warns(){for(Sign s:signs)if(s.warns)return true;return false;}
    }
    static final int MAX_TEXT=4096;
    private static Set<String> names(String... values){return new java.util.HashSet<>(java.util.Arrays.asList(values));}
    private static final Set<String> SHORT=names("bit.ly","tinyurl.com","t.co","goo.gl","is.gd","v.gd","ow.ly","cutt.ly","rb.gy","rebrand.ly","shorturl.at","tiny.cc","urlz.fr","urls.fr","lc.cx","t.ly","s.id","bl.ink","buff.ly","short.io","tinyurl.fr","shorturl.asia","qrco.de","linktr.ee","lnkd.in","dub.sh");
    /** Names used most often in fake messages, then the only places where each one is at home. */
    private static final String[][] BRANDS={
        {"ameli","ameli.fr"},{"impots","impots.gouv.fr"},{"antai","antai.gouv.fr"},{"laposte","laposte.fr","laposte.net","laposte.com"},
        {"colissimo","colissimo.fr","laposte.fr"},{"chronopost","chronopost.fr","chronopost.com"},{"mondialrelay","mondialrelay.fr","mondialrelay.com"},
        {"netflix","netflix.com"},{"paypal","paypal.com","paypal.fr","paypal.me"},{"leboncoin","leboncoin.fr"},{"franceconnect","franceconnect.gouv.fr"},
        {"creditagricole","credit-agricole.fr","credit-agricole.com"},{"labanquepostale","labanquepostale.fr"},{"moncompteformation","moncompteformation.gouv.fr"},
    };
    /** Endings accepted for an address written without "https://": "terminé.Merci" is not a link. */
    private static final Set<String> ENDINGS=names("fr","com","net","org","info","eu","be","ch","ca","lu","re","de","es","it","uk","nl","pt","pl","ru","cn","io","me","co","cc","tk","ml","ga","cf","gq","app","dev","top","xyz","shop","store","online","site","website","live","link","click","club","icu","vip","buzz","biz","pro","space","tech","cloud","life","help","support","services","delivery","finance","bank","sbs","cfd","cyou","rest","lol","fun","world","today","email","page","gd","ly","gl","gy","at","asia","sh");

    /** Null when the text holds no link. */
    static Link read(String raw){
        if(raw==null)return null;
        String text=raw.length()>MAX_TEXT?raw.substring(0,MAX_TEXT):raw;
        String first=null;boolean secure=true;Set<String> sites=new LinkedHashSet<>();
        // An explicit web address always comes before a name that merely looks like one.
        for(int pass=0;pass<2&&first==null;pass++)for(String token:text.split("[\\s<>\"«»“”|\\u200b\\u00a0]+")){
            String low=token.toLowerCase(Locale.ROOT);
            for(int at=0;pass==0&&(at=web(low,at))>=0;){
                boolean https=low.startsWith("https:",at);int start=at+(https?6:5);
                while(start<token.length()&&(token.charAt(start)=='/'||token.charAt(start)=='\\'))start++;
                String site=authority(token.substring(start));at=start;
                if(bare(site).isEmpty())continue;
                if(first==null){first=site;secure=https;}sites.add(bare(site));
            }
            if(pass==1){String site=loose(token);if(site!=null){if(first==null)first=site;sites.add(site);}}
        }
        return first==null?null:describe(first,secure,sites.size()>1);
    }
    private static int web(String low,int from){
        int a=low.indexOf("http://",from),b=low.indexOf("https://",from);
        return a<0?b:b<0?a:Math.min(a,b);
    }
    /** Like a browser, "\\" ends the site name exactly as "/" does. */
    private static String authority(String rest){
        int end=0;while(end<rest.length()&&"/\\?#".indexOf(rest.charAt(end))<0)end++;
        String site=rest.substring(0,end);
        String tail=site.indexOf('[')<0?").,;:!'’]}…":").,;:!'’}…";
        while(!site.isEmpty()&&tail.indexOf(site.charAt(site.length()-1))>=0)site=site.substring(0,site.length()-1);
        return site;
    }
    private static String loose(String token){
        int from=0;while(from<token.length()&&"([{'’".indexOf(token.charAt(from))>=0)from++;
        String site=authority(token.substring(from));
        if(site.indexOf('@')>=0)return null;
        String name=RuleParser.domain(bare(site));
        return name!=null&&ENDINGS.contains(name.substring(name.lastIndexOf('.')+1))?name:null;
    }
    /** The part after "@" and before the port: where the link really leads. */
    private static String bare(String site){
        String host=site.substring(site.lastIndexOf('@')+1).toLowerCase(Locale.ROOT);
        int port=host.lastIndexOf(':');
        return port>0&&!host.endsWith("]")?host.substring(0,port):host;
    }
    private static Link describe(String site,boolean secure,boolean many){
        EnumSet<Sign> signs=EnumSet.noneOf(Sign.class);
        if(site.indexOf('@')>=0)signs.add(Sign.DISGUISED);
        if(!secure)signs.add(Sign.PLAIN);if(many)signs.add(Sign.MANY);
        String shown=bare(site);
        if(shown.startsWith("[")||shown.matches("(0x[0-9a-f]+|[0-9]+)(\\.(0x[0-9a-f]+|[0-9]+)){0,3}\\.?")){signs.add(Sign.NUMERIC);return new Link(shown,null,false,signs);}
        String ascii=null;
        try{if(shown.indexOf('%')<0)ascii=java.net.IDN.toASCII(shown,java.net.IDN.ALLOW_UNASSIGNED);}catch(IllegalArgumentException unreadable){/* reported as an odd address */}
        String host=RuleParser.domain(ascii);
        if(host==null){signs.add(Sign.ODD);return new Link(shown.length()>80?shown.substring(0,80)+"…":shown,null,false,signs);}
        if(host.startsWith("xn--")||host.contains(".xn--"))signs.add(Sign.LETTERS);
        if(SHORT.contains(host.startsWith("www.")?host.substring(4):host))signs.add(Sign.SHORTENED);
        String brand=borrowed(host);if(brand!=null)signs.add(Sign.BRAND);
        return new Link(host,brand,true,signs);
    }
    private static boolean under(String host,String owner){return host.equals(owner)||host.endsWith("."+owner);}
    /** The official address of a well-known name written in a site that does not belong to it, or null. */
    private static String borrowed(String host){
        String joined=host.replace("-","");
        nextBrand:for(String[] brand:BRANDS){
            boolean written=false;
            // Short names must stand alone: "ameli" is not hidden in "amelie-photo.fr".
            if(brand[0].length()>=7)written=joined.contains(brand[0]);
            else for(String word:host.split("[.-]"))written|=word.equals(brand[0]);
            if(!written)continue;
            for(int i=1;i<brand.length;i++)if(under(host,brand[i]))continue nextBrand;
            return brand[1];
        }
        return null;
    }
    /** Worker thread. Two independent security services; a silence is never turned into a reassurance. */
    static Verdict verdict(Link link,Net.DnsExchange exchange)throws IOException{
        if(!link.named)return Verdict.SUSPECT;
        byte[] query=Net.addressQuery(link.host);
        byte[] main=ask(query,false,exchange);
        if(main!=null&&Net.hasAddress(query,main,true))return Verdict.DANGER;
        if(main!=null&&(main[3]&15)==3)return Verdict.ABSENT;
        boolean answered=main!=null&&(main[3]&15)==0;
        byte[] second=ask(query,true,exchange);
        // The second service refuses a dangerous site by denying that it exists.
        if(answered&&second!=null&&Net.hasAddress(query,main,false)&&(second[3]&15)==3)return Verdict.DANGER;
        boolean known=answered||second!=null&&(second[3]&15)==0&&Net.hasAddress(query,second,false);
        return link.warns()?Verdict.SUSPECT:known?Verdict.CLEAR:Verdict.UNAVAILABLE;
    }
    private static byte[] ask(byte[] query,boolean second,Net.DnsExchange exchange)throws IOException{
        try{return Net.securityOpinion(query,second,exchange);}
        catch(IOException failure){
            if(Thread.currentThread().isInterrupted())throw failure;
            return null;
        }
    }
}
