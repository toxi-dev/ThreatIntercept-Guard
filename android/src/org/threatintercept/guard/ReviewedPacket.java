package org.threatintercept.guard;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Strict, bounded interchange for unsigned context; never a source of trusted detection rules. */
final class ReviewedPacket {
    static final int CAPACITY=2000;
    private static final Set<String> EVIDENCE=new HashSet<>(Arrays.asList("user_review","trusted_hash_match","engine_detection","multiple_reported_matches","process_observation"));
    private static final Set<String> CORROBORATED=new HashSet<>(Arrays.asList("trusted_hash_match","engine_detection","multiple_reported_matches"));
    private static final Set<String> FIELDS=new HashSet<>(Arrays.asList("sha256","verdict","evidence","confidence","reviewed_at","record_id","revision"));
    private ReviewedPacket(){}

    static final class Claim{
        final ReviewedIntel.Record record;
        final String evidence,confidence;
        Claim(ReviewedIntel.Record record,String evidence,String confidence)throws IOException{
            if(record.reviewedAt.startsWith("0000-")||!EVIDENCE.contains(evidence)||!(CORROBORATED.contains(evidence)?"corroboration_claimed":"user_reported").equals(confidence))throw new IOException("Invalid claimed evidence category or confidence");
            this.record=record;this.evidence=evidence;this.confidence=confidence;
        }
        String persistent(){return record.persistent()+"\t"+evidence+"\t"+confidence;}
        static Claim decode(String value)throws IOException{
            if(value==null||value.length()>240)throw new IOException("Invalid imported review record");
            String[] f=value.split("\t",-1);
            if(f.length!=7)throw new IOException("Invalid imported review record");
            return new Claim(ReviewedIntel.Record.read(String.join("\t",Arrays.copyOf(f,5))),f[5],f[6]);
        }
    }

    /** Only ASCII protocol fields are admissible, including names. Reject escape forms and duplicate keys. */
    static List<Claim> parse(byte[] packet)throws IOException{
        if(packet==null||packet.length==0||packet.length>ReviewedIntel.EXPORT_BYTES)throw new IOException("Review packet must be 1–24 KiB");
        for(byte b:packet)if((b&255)>127)throw new IOException("Non-ASCII review packet field");
        Parser p=new Parser(new String(packet,StandardCharsets.US_ASCII));
        Set<String> fields=new HashSet<>();
        List<Claim> records=null;boolean product=false,schema=false;
        p.expect('{');
        while(true){
            String key=p.string();if(!fields.add(key))throw new IOException("Duplicate packet field");
            p.expect(':');
            switch(key){
                case "schema":schema=p.integer()==1;break;
                case "product":product="ThreatIntercept Guard".equals(p.string());break;
                case "records":records=p.records();break;
                default:throw new IOException("Unexpected packet field");
            }
            if(p.take('}'))break;p.expect(',');
        }
        if(!schema||!product||records==null||fields.size()!=3||!p.done())throw new IOException("Unsupported review packet");
        return records;
    }
    static byte[] read(InputStream input)throws IOException{
        if(input==null)throw new IOException("Cannot open review packet");
        ByteArrayOutputStream result=new ByteArrayOutputStream();byte[] buffer=new byte[4096];int r;
        try(InputStream in=input){
            while((r=in.read(buffer))!=-1){if(r==0)throw new IOException("Unable to read complete review packet");if(result.size()+r>ReviewedIntel.EXPORT_BYTES)throw new IOException("Review packet exceeds 24 KiB");result.write(buffer,0,r);}
        }
        return result.toByteArray();
    }
    private static final class Parser{
        final String s;int pos;
        Parser(String s){this.s=s;}
        void white(){while(pos<s.length()&&(s.charAt(pos)==' '||s.charAt(pos)=='\t'||s.charAt(pos)=='\r'||s.charAt(pos)=='\n'))pos++;}
        boolean take(char c){white();if(pos<s.length()&&s.charAt(pos)==c){pos++;return true;}return false;}
        void expect(char c)throws IOException{if(!take(c))throw new IOException("Malformed review packet");}
        boolean done(){white();return pos==s.length();}
        String string()throws IOException{
            expect('"');int start=pos;
            while(pos<s.length()){
                char c=s.charAt(pos++);
                if(c=='"')return s.substring(start,pos-1);
                if(c=='\\'||c<32||pos-start>100)throw new IOException("Invalid review JSON string");
            }
            throw new IOException("Unterminated review field");
        }
        int integer()throws IOException{
            white();int start=pos;
            while(pos<s.length()&&s.charAt(pos)>='0'&&s.charAt(pos)<='9'){
                pos++;if(pos-start>10)throw new IOException("Invalid review integer");
            }
            if(pos==start||(pos-start>1&&s.charAt(start)=='0'))throw new IOException("Invalid review integer");
            try{return Integer.parseInt(s.substring(start,pos));}catch(NumberFormatException e){throw new IOException("Invalid review integer");}
        }
        List<Claim> records()throws IOException{
            expect('[');List<Claim> list=new ArrayList<>();Set<String> ids=new HashSet<>();
            if(take(']'))throw new IOException("Empty review packet");
            while(true){
                if(list.size()>=ReviewedIntel.EXPORT_LIMIT)throw new IOException("Maximum 25 claims per packet");
                Claim claim=record();if(!ids.add(claim.record.id))throw new IOException("Duplicate claim ID within packet");
                list.add(claim);
                if(take(']'))return list;expect(',');
            }
        }
        Claim record()throws IOException{
            expect('{');Map<String,String> values=new HashMap<>();int revision=0;Set<String> fields=new HashSet<>();
            while(true){
                String key=string();if(!FIELDS.contains(key)||!fields.add(key))throw new IOException("Unexpected or duplicate review field");
                expect(':');
                if(key.equals("revision"))revision=integer();else values.put(key,string());
                if(take('}'))break;expect(',');
            }
            if(!fields.equals(FIELDS))throw new IOException("Incomplete review record");
            ReviewedIntel.Record record=new ReviewedIntel.Record(values.get("sha256"),values.get("verdict"),values.get("reviewed_at"),values.get("record_id"),revision);
            if(record.reviewedAt.startsWith("0000-"))throw new IOException("Invalid review timestamp");
            return new Claim(record,values.get("evidence"),values.get("confidence"));
        }
    }

    static Map<String,Claim> load(Set<String> stored)throws IOException{
        if(stored.size()>CAPACITY)throw new IOException("Imported review limit exceeded");
        Map<String,Claim> result=new HashMap<>();
        for(String line:stored){Claim claim=Claim.decode(line);if(result.put(claim.record.id,claim)!=null)throw new IOException("Duplicate imported review ID");}
        return result;
    }

    static final class Merge{
        final Map<String,Claim> rows;final int updated,duplicates,stale;
        Merge(Map<String,Claim> rows,int updated,int duplicates,int stale){this.rows=rows;this.updated=updated;this.duplicates=duplicates;this.stale=stale;}
    }
    static Merge merge(Map<String,ReviewedIntel.Record> local,Map<String,Claim> existing,List<Claim> incoming)throws IOException{
        if(incoming.isEmpty()||incoming.size()>ReviewedIntel.EXPORT_LIMIT||existing.size()>CAPACITY)throw new IOException("Unsupported review packet size");
        Map<String,ReviewedIntel.Record> localIds=new HashMap<>();for(ReviewedIntel.Record r:local.values())localIds.put(r.id,r);
        Map<String,Claim> next=new HashMap<>(existing);Set<String> seen=new HashSet<>();
        int updated=0,duplicates=0,stale=0;
        for(Claim claim:incoming){
            ReviewedIntel.Record r=claim.record;
            if(!seen.add(r.id))throw new IOException("Duplicate claim ID");
            ReviewedIntel.Record localRecord=localIds.get(r.id);
            if(localRecord!=null){
                Claim localClaim=new Claim(localRecord,"user_review","user_reported");
                if(!localClaim.persistent().equals(claim.persistent()))throw new IOException("Packet conflicts with a local review identity");
                duplicates++;continue;
            }
            Claim old=next.get(r.id);
            if(old!=null){
                if(!old.record.hash.equals(r.hash))throw new IOException("Claim ID reused for another fingerprint");
                if(r.revision<old.record.revision){stale++;continue;}
                if(r.revision==old.record.revision){
                    if(!old.persistent().equals(claim.persistent()))throw new IOException("Conflicting data for the same claim revision");
                    duplicates++;continue;
                }
            }else if(next.size()>=CAPACITY)throw new IOException("Imported claim storage is full");
            next.put(r.id,claim);updated++;
        }
        return new Merge(Collections.unmodifiableMap(next),updated,duplicates,stale);
    }

    static final class Effective{
        final Set<String> local,imported;
        final int localRecords,importedClaims,maliciousClaims,suppressedByLocal;
        Effective(Map<String,ReviewedIntel.Record> own,Map<String,Claim> claims){
            local=ReviewedIntel.malicious(own);Set<String> active=new HashSet<>();
            int malicious=0,suppressed=0;
            for(Claim claim:claims.values()){
                ReviewedIntel.Record r=claim.record;
                if(!r.verdict.equals("malicious"))continue;
                malicious++;
                if(own.containsKey(r.hash)){if(!local.contains(r.hash))suppressed++;continue;}
                active.add(r.hash);
            }
            imported=Collections.unmodifiableSet(active);localRecords=own.size();importedClaims=claims.size();maliciousClaims=malicious;suppressedByLocal=suppressed;
        }
        boolean sameMatches(Effective other){return local.equals(other.local)&&imported.equals(other.imported);}
    }
    static Effective empty(){return new Effective(Collections.emptyMap(),Collections.emptyMap());}
}
