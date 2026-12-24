package fr.pepouz.app;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.security.*;
import java.nio.file.*;
import java.util.concurrent.atomic.*;

/** Independent bounded synthetic checks; no live rules, production storage or network. */
final class CyberSelfTest {
    static final int EXPECTED=16;
    private CyberSelfTest() {}
    interface Attempt {void run()throws Exception;}
    private static void rejects(Attempt action)throws Exception {
        try{action.run();}catch(InterruptedIOException interrupted){throw interrupted;}catch(IOException expected){return;}
        throw new AssertionError("Expected rejection");
    }
    private static Set<String> domains()throws IOException{return SecurityDomainFeed.read(new ByteArrayInputStream("bad.example.test\n".getBytes(StandardCharsets.US_ASCII)));}
    private static FilterIndex merged()throws IOException{return SecurityDomainFeed.candidate(Collections.singleton("ads.example.test"),Collections.singleton("safe.bad.example.test"),domains(),Collections.singleton("explicit.bad.example.test"));}
    /** Ephemeral synthetic key, never stored or used as a production trust anchor. */
    private static final class Fixture {
        final byte[] body="bad.example.test\n".getBytes(StandardCharsets.US_ASCII);
        final byte[] digest, signature, nextSignature;
        final PublicKey key;
        Fixture()throws Exception {
            RuleParser.checkInterrupted();
            KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);
            KeyPair pair=generator.generateKeyPair();RuleParser.checkInterrupted();
            key=pair.getPublic();digest=MessageDigest.getInstance("SHA-256").digest(body);
            Signature signer=Signature.getInstance("SHA256withRSA");signer.initSign(pair.getPrivate());
            signer.update(SecurityFeedManifest.canonical("synthetic",2,200,body.length,digest));signature=signer.sign();
            signer.initSign(pair.getPrivate());
            signer.update(SecurityFeedManifest.canonical("synthetic",3,300,body.length,digest));nextSignature=signer.sign();
        }
        SecurityFeedManifest verify(long floor,byte[] sig)throws IOException {
            return SecurityFeedManifest.verify("synthetic",key,floor,100,"synthetic",2,200,body.length,digest,sig);
        }
    }
    private static SecurityFeedRefresh staged()throws IOException {
        return new SecurityFeedRefresh(Collections.singleton("ads.example.test"),Collections.singleton("safe.bad.example.test"));
    }
    /** Each disk scenario owns a freshly created directory under the caller's private cache. */
    private static final class Scratch implements AutoCloseable {
        final Path path;
        Scratch(Path parent)throws IOException {path=Files.createTempDirectory(parent,"pepouz-cyber-test-");}
        public void close()throws IOException {
            try(DirectoryStream<Path> entries=Files.newDirectoryStream(path)){
                for(Path entry:entries)Files.deleteIfExists(entry);
            }
            Files.delete(path);
        }
    }
    private static SecurityFeedStore seed(Scratch scratch,Fixture f)throws IOException {
        SelfTest.require(f!=null);
        SecurityFeedStore store=new SecurityFeedStore(scratch.path,"synthetic",f.key);
        store.commit(100,2,200,f.digest,f.signature,f.body);
        return store;
    }
    static SelfTest.Report run(Path privateCache){
        SelfTest.Report r=new SelfTest.Report();
        r.check("CYBER-PARSE",()->{SelfTest.require(domains().equals(Collections.singleton("bad.example.test")));return "Liste synthétique acceptée";});
        r.check("CYBER-PARSE-REJECT",()->{rejects(()->SecurityDomainFeed.read(new ByteArrayInputStream("https://bad.example.test\n".getBytes(StandardCharsets.US_ASCII))));return "Entrée hors format refusée";});
        r.check("CYBER-FILTER",()->{FilterIndex i=merged();SelfTest.require(i.blocked("ads.example.test")&&i.blocked("sub.bad.example.test")&&!i.blocked("notbad.example.test"));return "Couches indépendantes et frontières de suffixe";});
        r.check("CYBER-EXCEPTION",()->{FilterIndex i=merged();SelfTest.require(i.blocked("safe.bad.example.test")&&i.blocked("sub.safe.bad.example.test")&&i.blocked("bad.example.test")&&!i.blocked("explicit.bad.example.test"));return "Exceptions indépendantes";});
        r.check("CYBER-EXPIRY",()->{SecurityFeedManifest.requireFresh(200,100);rejects(()->SecurityFeedManifest.requireFresh(200,200));return "Expiration refusée";});
        r.check("CYBER-CACHE",()->{
            AtomicReference<SecurityRulePublication.State> state=new AtomicReference<>(SecurityRulePublication.State.plain(new FilterIndex(Collections.emptySet(),Collections.emptySet()),true,false));
            AtomicInteger calls=new AtomicInteger(); Resolver resolver=new Resolver(q->{calls.incrementAndGet();return SelfTest.answer(q);},()->0L,()->state.get().generation());
            NetworkDiagnostics stats=new NetworkDiagnostics();byte[] q=SelfTest.query("bad.example.test",1);
            for(int c=0;c<4;c++)SelfTest.require((DnsPolicy.resolveCurrent(q,state::get,resolver,stats,c,()->0L)[3]&15)==0);
            SelfTest.require(calls.get()==1);state.set(SecurityRulePublication.State.plain(merged(),true,false));
            for(int c=0;c<4;c++)SelfTest.require((DnsPolicy.resolveCurrent(q,state::get,resolver,stats,c,()->0L)[3]&15)==3);
            SelfTest.require(calls.get()==1);return "Cache ancien sans contournement sur quatre canaux logiques";
        });
        // A shared fixture is initialized within a reported check, not before cancellation handling.
        final Fixture[] fixture=new Fixture[1];
        r.check("CYBER-SIGNATURE",()->{
            Fixture f=new Fixture();fixture[0]=f;
            byte[] wire=SecurityManifestWire.encode("synthetic",2,200,f.body.length,f.digest,f.signature);
            SecurityManifestWire.Declaration d=SecurityManifestWire.decode(wire);
            SecurityFeedManifest m=SecurityFeedManifest.verify("synthetic",f.key,1,100,d.source,d.sequence,d.expires,d.length,d.digest(),d.signature());
            SelfTest.require(m.sequence()==2&&m.length()==f.body.length&&MessageDigest.isEqual(m.digest(),f.digest));
            return "Manifeste synthétique signé et décodé";
        });
        r.check("CYBER-SIGNATURE-REJECT",()->{
            Fixture f=fixture[0];SelfTest.require(f!=null);byte[] altered=f.signature.clone();altered[0]^=1;
            rejects(()->f.verify(1,altered));
            rejects(()->SecurityFeedManifest.verify("other",f.key,1,100,"synthetic",2,200,f.body.length,f.digest,f.signature));
            return "Signature altérée et source inattendue refusées";
        });
        r.check("CYBER-SEQUENCE",()->{
            Fixture f=fixture[0];SelfTest.require(f!=null);f.verify(1,f.signature);
            rejects(()->f.verify(2,f.signature));rejects(()->f.verify(3,f.signature));
            return "Séquence égale ou inférieure au plancher fourni refusée";
        });
        r.check("CYBER-INTEGRITY",()->{
            Fixture f=fixture[0];SelfTest.require(f!=null);SecurityFeedManifest m=f.verify(1,f.signature);
            SecurityFeedRefresh stage=staged();FilterIndex before=stage.active();byte[] altered=f.body.clone();altered[0]='x';
            rejects(()->stage.refresh(new ByteArrayInputStream(altered),m.length(),m.digest()));
            rejects(()->stage.refresh(new ByteArrayInputStream(Arrays.copyOf(f.body,f.body.length-1)),m.length(),m.digest()));
            SelfTest.require(stage.active()==before);return "Contenu altéré ou tronqué refusé, index préservé";
        });
        r.check("CYBER-REFRESH-RECOVERY",()->{
            Fixture f=fixture[0];SelfTest.require(f!=null);SecurityFeedManifest m=f.verify(1,f.signature);
            SecurityFeedRefresh stage=staged();FilterIndex before=stage.active();
            rejects(()->stage.refresh(new ByteArrayInputStream(f.body){@Override public void close()throws IOException{throw new IOException("Synthetic close failure");}},m.length(),m.digest()));
            SelfTest.require(stage.active()==before);stage.refresh(new ByteArrayInputStream(f.body),m.length(),m.digest());
            SelfTest.require(stage.active()!=before&&stage.active().blocked("bad.example.test")&&stage.active().blocked("ads.example.test")&&stage.active().blocked("safe.bad.example.test"));
            return "Nouvel essai en mémoire après échec de fermeture";
        });
        r.check("CYBER-STORE-REOPEN",()->{
            Fixture f=fixture[0];
            try(Scratch scratch=new Scratch(privateCache)){
                seed(scratch,f);
                SecurityFeedStore reopened=new SecurityFeedStore(scratch.path,"synthetic",f.key);
                SelfTest.require(reopened.load(100).equals(domains())&&reopened.floor()==2);
                rejects(()->reopened.load(200));SelfTest.require(reopened.floor()==2);
                rejects(()->reopened.commit(100,2,200,f.digest,f.signature,f.body));
                SelfTest.require(reopened.floor()==2);
            }
            return "Réouverture, expiration et refus de séquence déjà enregistrée";
        });
        r.check("CYBER-STORE-CORRUPTION",()->{
            Fixture f=fixture[0];
            try(Scratch scratch=new Scratch(privateCache)){
                SecurityFeedStore store=seed(scratch,f);
                Path file=scratch.path.resolve("security-feed.bin");
                byte[] saved=Files.readAllBytes(file), corrupted=saved.clone();corrupted[corrupted.length-1]^=1;
                Files.write(file,corrupted);
                rejects(()->store.load(100));rejects(store::floor);
                rejects(()->store.commit(100,3,300,f.digest,f.nextSignature,f.body));
                // Restore only the synthetic original fixture, not a production backup.
                Files.write(file,saved);
                SelfTest.require(store.floor()==2&&store.load(100).equals(domains()));
            }
            return "Corruption refusée ; relecture après restauration explicite du témoin";
        });
        r.check("CYBER-STORE-RECOVERY",()->{
            Fixture f=fixture[0];
            try(Scratch scratch=new Scratch(privateCache)){
                SecurityFeedStore store=seed(scratch,f);
                SecurityFeedStore before=new SecurityFeedStore(scratch.path,"synthetic",f.key,renamed->{if(!renamed)throw new IOException("Synthetic failure");});
                rejects(()->before.commit(100,3,300,f.digest,f.nextSignature,f.body));
                SelfTest.require(store.floor()==2&&store.load(100).equals(domains()));
                SecurityFeedStore after=new SecurityFeedStore(scratch.path,"synthetic",f.key,renamed->{if(renamed)throw new IOException("Synthetic failure");});
                rejects(()->after.commit(100,3,300,f.digest,f.nextSignature,f.body));
                SecurityFeedStore reopened=new SecurityFeedStore(scratch.path,"synthetic",f.key);
                SelfTest.require(reopened.floor()==3&&reopened.load(100).equals(domains()));
                rejects(()->reopened.commit(100,2,200,f.digest,f.signature,f.body));
            }
            return "Échecs simulés avant/après renommage ; état relu et recul refusé";
        });
        r.measure("CYBER-BENCH-MERGE",()->{
            Set<String> ads=benchmarkDomains("ads"), security=benchmarkDomains("security");
            Set<String> exceptions=Collections.singleton("safe.d0.security.example.test");
            return "rules=4096 exceptions=1 "+SelfTest.benchmark(2,8,()->{
                FilterIndex index=SecurityDomainFeed.candidate(ads,Collections.emptySet(),security,exceptions);
                SelfTest.require(index.denyCount()==4096&&index.allowCount()==1&&index.auditSample());
                return index.denyCount();
            });
        });
        r.measure("CYBER-BENCH-LOOKUP",()->{
            FilterIndex index=SecurityDomainFeed.candidate(benchmarkDomains("ads"),Collections.emptySet(),benchmarkDomains("security"),Collections.singleton("safe.d0.security.example.test"));
            return "rules=4096 exceptions=1 decisions_per_sample=4 "+SelfTest.benchmark(128,1024,()->{
                SelfTest.require(index.blocked("sub.d2047.ads.example.test")&&index.blocked("d1024.security.example.test")&&!index.blocked("safe.d0.security.example.test")&&!index.blocked("unrelated.example.test"));
                return 2;
            });
        });
        return r;
    }
    private static Set<String> benchmarkDomains(String layer)throws IOException {
        Set<String> rules=new HashSet<>();
        for(int i=0;i<2048;i++){
            RuleParser.checkInterrupted();rules.add("d"+i+"."+layer+".example.test");
        }
        return rules;
    }
    // Coverage describes execution of the synthetic plan, not device safety.
    private static final String[][] PLAN={
        {"Filtrage et cache","CYBER-PARSE","CYBER-PARSE-REJECT","CYBER-FILTER","CYBER-EXCEPTION","CYBER-EXPIRY","CYBER-CACHE"},
        {"Authentification et reprise en mémoire","CYBER-SIGNATURE","CYBER-SIGNATURE-REJECT","CYBER-SEQUENCE","CYBER-INTEGRITY","CYBER-REFRESH-RECOVERY"},
        {"Stockage isolé","CYBER-STORE-REOPEN","CYBER-STORE-CORRUPTION","CYBER-STORE-RECOVERY"},
        {"Mesures synthétiques","CYBER-BENCH-MERGE","CYBER-BENCH-LOOKUP"}
    };
    static String coverage(SelfTest.Report r){
        Map<String,SelfTest.Report.Entry> found=new HashMap<>();
        Set<String> duplicates=new HashSet<>(), expected=new HashSet<>();
        for(String[] family:PLAN)for(int i=1;i<family.length;i++)expected.add(family[i]);
        int unexpected=0;
        for(SelfTest.Report.Entry e:r.snapshot()){
            if(!expected.contains(e.id)){unexpected++;continue;}
            if(found.put(e.id,e)!=null)duplicates.add(e.id);
        }
        StringBuilder b=new StringBuilder("Couverture du plan synthétique (pas un score de sécurité)\n");
        int missing=0,invalid=0;
        for(String[] family:PLAN){
            int pass=0,info=0,fail=0,skip=0,absent=0,bad=0;
            for(int i=1;i<family.length;i++){
                String id=family[i];SelfTest.Report.Entry e=found.get(id);
                if(e==null){absent++;continue;}
                boolean measure=id.startsWith("CYBER-BENCH-");
                if(duplicates.contains(id)||e.scope!=SelfTest.Scope.SYNTHETIC){bad++;continue;}
                switch(e.status){
                    case PASS: if(measure)bad++;else pass++;break;
                    case INFO: if(measure)info++;else bad++;break;
                    case FAIL: fail++;break;
                    case SKIP: skip++;break;
                    default: bad++;break;
                }
            }
            missing+=absent;invalid+=bad;
            b.append(family[0]).append(" : ").append(pass).append(" PASS / ").append(info).append(" INFO / ").append(fail).append(" FAIL / ").append(skip).append(" SKIP / ").append(absent).append(" absents / ").append(bad).append(" incohérents\n");
        }
        return b.append("Plan : ").append(expected.size()).append(" entrées ; ").append(missing).append(" absentes ; ").append(invalid).append(" incohérentes ; ").append(unexpected).append(" hors plan\n").toString();
    }
    static String report(SelfTest.Report r){return "Pépouz' — Autotests cyberprotection DNS (format 1)\nScénarios synthétiques locaux, sans réseau ni règles actives. Clé de test éphémère, fichiers synthétiques temporaires dans le cache privé ; réouverture et échecs simulés, sans preuve de durabilité après coupure électrique. Ne prouve ni le passage TUN, ni la protection réelle, ni l’absence d’infection.\nMesures INFO : temps synthétiques sur cet appareil, sans seuil de performance ni mesure réseau ; lookup = quatre décisions par échantillon.\nEntrées : "+r.snapshot().size()+" / "+EXPECTED+"\n"+coverage(r)+r.text();}
}
