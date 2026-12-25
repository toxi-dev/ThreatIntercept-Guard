package org.threatintercept.guard;

import java.io.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ReviewedPacketTest{
    interface Checked{void run()throws Exception;}
    static void require(boolean b,String m){if(!b)throw new AssertionError(m);}
    static void refused(Checked fn)throws Exception{
        boolean rejected=false;try{fn.run();}catch(IOException expected){rejected=true;}
        require(rejected,"invalid packet accepted");
    }
    static byte[] utf(String s){return s.getBytes(StandardCharsets.UTF_8);}
    static String packet(String rows){return "{\"schema\":1,\"product\":\"ThreatIntercept Guard\",\"records\":["+rows+"]}";}
    static String record(String hash,String id,String verdict,int revision,String evidence,String confidence){
        return "{\"sha256\":\""+hash+"\",\"verdict\":\""+verdict+"\",\"evidence\":\""+evidence+"\",\"confidence\":\""+confidence+"\",\"reviewed_at\":\"2026-12-25T18:00:00Z\",\"record_id\":\""+id+"\",\"revision\":"+revision+"}";
    }
    public static void main(String[] args)throws Exception{
        byte[] harmless=utf("synthetic reviewed packet test");
        ScanEngine.Result plain=ScanEngine.scan(new ByteArrayInputStream(harmless),"fixture",Collections.emptyMap(),new AtomicBoolean());
        String hash=plain.sha256,id=UUID.randomUUID().toString(),another=UUID.randomUUID().toString();
        String malicious=record(hash,id,"malicious",1,"engine_detection","corroboration_claimed");
        String second=record(hash,another,"malicious",1,"user_review","user_reported");
        List<ReviewedPacket.Claim> claims=ReviewedPacket.parse(utf(packet(malicious+","+second)));
        Map<String,ReviewedIntel.Record> local=new HashMap<>();
        Map<String,ReviewedPacket.Claim> existing=new HashMap<>();
        ReviewedPacket.Merge first=ReviewedPacket.merge(local,existing,claims);
        require(first.updated==2&&existing.isEmpty(),"merge mutated input");
        existing.putAll(first.rows);
        ReviewedPacket.Effective active=new ReviewedPacket.Effective(local,existing);
        require(active.imported.size()==1&&active.importedClaims==2&&active.maliciousClaims==2,"distinct claim context");
        ScanEngine.Result learned=ScanEngine.reviewed(plain,active);
        require(learned.status.equals("IMPORTED REVIEW"),"imported advisory");
        require(!PurgePolicy.allowed(true,false,"IMPORTED REVIEW",hash,true,true,hash),"imported purge");
        require(ReviewedPacket.merge(local,existing,claims).duplicates==2,"same revision dedup");
        List<ReviewedPacket.Claim> revoked=ReviewedPacket.parse(utf(packet(record(hash,id,"revoked",2,"user_review","user_reported"))));
        Map<String,ReviewedPacket.Claim> after=new HashMap<>(ReviewedPacket.merge(local,existing,revoked).rows);
        require(ReviewedPacket.merge(local,after,claims).stale==1,"stale revision resurrected");
        require(new ReviewedPacket.Effective(local,after).imported.size()==1,"second still active");
        ReviewedIntel.Record fp=ReviewedIntel.change(local,hash,"false_positive");local.put(hash,fp);
        require(new ReviewedPacket.Effective(local,after).imported.isEmpty(),"local correction did not win");
        ScanEngine.Result trusted=ScanEngine.scan(new ByteArrayInputStream(harmless),"fixture",Collections.singletonMap(hash,"independent fixture"),new AtomicBoolean());
        require(ScanEngine.reviewed(trusted,new ReviewedPacket.Effective(local,after)).status.equals("HASH MATCH"),"independent signature hidden");
        String conflicting=record(hash,id,"false_positive",2,"user_review","user_reported");
        refused(()->ReviewedPacket.merge(local,after,ReviewedPacket.parse(utf(packet(conflicting)))));
        String wrongHash=record("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",id,"malicious",3,"user_review","user_reported");
        refused(()->ReviewedPacket.merge(local,after,ReviewedPacket.parse(utf(packet(wrongHash)))));
        String ownConflict=record(hash,fp.id,"malicious",2,"user_review","user_reported");
        refused(()->ReviewedPacket.merge(local,after,ReviewedPacket.parse(utf(packet(ownConflict)))));
        require(ReviewedPacket.merge(local,after,ReviewedPacket.parse(ReviewedIntel.export(local.values()))).duplicates==1,"own exact export dedup");
        Set<String> persisted=new HashSet<>();for(ReviewedPacket.Claim c:after.values())persisted.add(c.persistent());
        require(ReviewedPacket.load(persisted).size()==2,"round trip");
        for(String invalid:new String[]{
          packet(malicious+","+malicious), packet(malicious.replace("\"revision\":1","\"revision\":true")), packet(malicious.replace("\"revision\":1","\"revision\":1.0")),
          packet(malicious.replace("\"revision\":1","\"revision\":0")),packet(malicious.replace("\"revision\":1","\"revision\":2147483648")),
          packet(malicious.replace("\"revision\":1","\"revision\":1,\"revision\":1")),packet(malicious.replace("\"revision\":1","\"password\":\"no\",\"revision\":1")),
          packet(malicious.replace(hash,ScanEngine.EICAR_SHA256)),packet(malicious.replace("corroboration_claimed","user_reported")),
          packet(malicious.replace("2026-12-25T18:00:00Z","2026-02-31T18:00:00Z")),packet(malicious.replace("\"sha256\"","\"path\"")),
          packet(malicious)+"{}",packet(malicious).replace("\"schema\":1","\"schema\":2"),packet(malicious).replace("\"schema\":1","\"schema\":1,\"schema\":1"),
          packet(""),packet(malicious).replace("ThreatIntercept Guard","ThreatIntercept Guard☃")
        })refused(()->ReviewedPacket.parse(utf(invalid)));
        refused(()->ReviewedPacket.parse(new byte[ReviewedIntel.EXPORT_BYTES+1]));
        refused(()->ReviewedPacket.read(new ByteArrayInputStream(new byte[ReviewedIntel.EXPORT_BYTES+1])));
        StringJoiner tooMany=new StringJoiner(",");for(int i=0;i<26;i++)tooMany.add(record(hash,UUID.randomUUID().toString(),"malicious",1,"user_review","user_reported"));
        refused(()->ReviewedPacket.parse(utf(packet(tooMany.toString()))));
        require(ReviewedPacket.parse(utf(" {\n \"records\":["+malicious+"], \"product\":\"ThreatIntercept Guard\", \"schema\":1 }\n")).size()==1,"unordered whitespace export");
        System.out.println("PASS: strict schema/size/count/duplicate/EICAR/confidence/extra-field rejection; isolated imported claims, revision dedup/conflict/revocation, local precedence, independent detection and review-only status.");
    }
}
