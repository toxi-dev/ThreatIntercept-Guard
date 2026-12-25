package org.threatintercept.guard;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ReviewedIntelTest{
    static void require(boolean ok,String msg){if(!ok)throw new AssertionError(msg);}
    static void bad(Checked action)throws Exception{boolean refused=false;try{action.run();}catch(IOException expected){refused=true;}require(refused,"invalid record accepted");}
    interface Checked{void run()throws Exception;}
    public static void main(String[] args)throws Exception{
        byte[] harmless="guard reviewed intel test".getBytes(StandardCharsets.UTF_8);
        ScanEngine.Result plain=ScanEngine.scan(new ByteArrayInputStream(harmless),"fixture",Collections.emptyMap(),new AtomicBoolean());
        Map<String,ReviewedIntel.Record> rows=new HashMap<>();
        ReviewedIntel.Record r=ReviewedIntel.change(rows,plain.sha256,"malicious");rows.put(r.hash,r);
        require(r.revision==1,"first revision");
        require(ReviewedIntel.change(rows,r.hash,r.verdict)==r,"dedup");
        require(ScanEngine.reviewed(plain,ReviewedIntel.malicious(rows)).status.equals("LOCAL REVIEW"),"learned exact match");
        ScanEngine.Result signed=ScanEngine.scan(new ByteArrayInputStream(harmless),"fixture",Collections.singletonMap(plain.sha256,"official fixture"),new AtomicBoolean());
        require(ScanEngine.reviewed(signed,ReviewedIntel.malicious(rows)).status.equals("HASH MATCH"),"independent exact evidence precedence");
        require(!PurgePolicy.allowed(true,false,"LOCAL REVIEW",r.hash,true,true,r.hash),"local report purge");
        ReviewedIntel.Record fp=ReviewedIntel.change(rows,r.hash,"false_positive");rows.put(r.hash,fp);
        require(fp.id.equals(r.id)&&fp.revision==2,"stable id and incremented revision");
        require(ReviewedIntel.malicious(rows).isEmpty(),"false positive still learned");
        require(ScanEngine.reviewed(signed,ReviewedIntel.malicious(rows)).status.equals("HASH MATCH"),"false positive bypassed official signature");
        ReviewedIntel.Record revoked=ReviewedIntel.change(rows,r.hash,"revoked");rows.put(r.hash,revoked);
        require(revoked.id.equals(r.id)&&revoked.revision==3,"revocation history");
        require(ReviewedIntel.load(Collections.singleton(revoked.persistent())).get(r.hash).revision==3,"strict persistence");
        String json=new String(ReviewedIntel.export(rows.values()),StandardCharsets.UTF_8);
        for(String needle:new String[]{"\"schema\":1","\"product\":\"ThreatIntercept Guard\"","\"sha256\":\""+r.hash+"\"","\"verdict\":\"revoked\"","\"evidence\":\"user_review\"","\"confidence\":\"user_reported\"","\"revision\":3","\"record_id\":\""+r.id+"\""})require(json.contains(needle),"missing schema field "+needle);
        require(!json.contains("fixture"),"filename leaked");
        bad(()->ReviewedIntel.change(rows,ScanEngine.EICAR_SHA256,"malicious"));bad(()->ReviewedIntel.change(rows,"../file","malicious"));
        bad(()->ReviewedIntel.export(Arrays.asList(r,fp)));bad(()->ReviewedIntel.load(new HashSet<>(Arrays.asList(r.persistent(),fp.persistent()))));
        List<ReviewedIntel.Record> many=new ArrayList<>();
        for(int i=0;i<26;i++)many.add(ReviewedIntel.change(Collections.emptyMap(),String.format(Locale.ROOT,"%064x",i),"malicious"));
        bad(()->ReviewedIntel.export(many));require(ReviewedIntel.export(many.subList(0,25)).length<ReviewedIntel.EXPORT_BYTES,"export size");
        System.out.println("PASS: exact local review-only match, independent signature precedence, no purge, dedup/revisions/revocation, privacy-preserving schema, EICAR rejection and export limits.");
    }
}
