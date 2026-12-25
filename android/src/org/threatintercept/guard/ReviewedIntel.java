package org.threatintercept.guard;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

/** Owner-reviewed hashes only. Independent engine and trusted indicators always take precedence. */
final class ReviewedIntel {
    static final int CAPACITY=500, EXPORT_LIMIT=25, EXPORT_BYTES=24*1024;
    private static final Set<String> VERDICTS=new HashSet<>(Arrays.asList("malicious","false_positive","revoked"));
    private ReviewedIntel(){}

    static boolean eligible(String sha256){
        return sha256!=null&&sha256.matches("[0-9a-f]{64}")&&!sha256.equals(ScanEngine.EICAR_SHA256);
    }
    static final class Record {
        final String hash,verdict,reviewedAt,id;
        final int revision;
        Record(String hash,String verdict,String reviewedAt,String id,int revision)throws IOException{
            if(!eligible(hash)||!VERDICTS.contains(verdict)||revision<1)throw new IOException("Invalid review record");
            try{
                if(!reviewedAt.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")||!Instant.parse(reviewedAt).toString().equals(reviewedAt))throw new IOException("Invalid review timestamp");
                UUID uuid=UUID.fromString(id);if(uuid.version()!=4||uuid.variant()!=2||!uuid.toString().equals(id))throw new IOException("Invalid review record ID");
            }catch(RuntimeException e){throw new IOException("Invalid review record",e);}
            this.hash=hash;this.verdict=verdict;this.reviewedAt=reviewedAt;this.id=id;this.revision=revision;
        }
        String persistent(){return hash+"\t"+verdict+"\t"+reviewedAt+"\t"+id+"\t"+revision;}
        String json(){return "{\"sha256\":\""+hash+"\",\"verdict\":\""+verdict+"\",\"evidence\":\"user_review\",\"confidence\":\"user_reported\",\"reviewed_at\":\""+reviewedAt+"\",\"record_id\":\""+id+"\",\"revision\":"+revision+"}";}
        static Record read(String line)throws IOException{
            String[] fields=line.split("\t",-1);
            if(fields.length!=5||!fields[4].matches("[1-9][0-9]{0,9}"))throw new IOException("Invalid stored review");
            try{return new Record(fields[0],fields[1],fields[2],fields[3],Integer.parseInt(fields[4]));}
            catch(RuntimeException e){throw new IOException("Invalid stored review",e);}
        }
    }

    static Map<String,Record> load(Set<String> stored)throws IOException{
        if(stored.size()>CAPACITY)throw new IOException("Review limit exceeded");
        Map<String,Record> map=new HashMap<>();Set<String> ids=new HashSet<>();
        for(String line:stored){
            if(line==null||line.length()>180)throw new IOException("Invalid review record");
            Record record=Record.read(line);
            if(map.put(record.hash,record)!=null||!ids.add(record.id))throw new IOException("Duplicate review identity");
        }
        return map;
    }

    static Record change(Map<String,Record> existing,String hash,String verdict)throws IOException{
        if(!eligible(hash)||!VERDICTS.contains(verdict))throw new IOException("Ineligible review");
        Record before=existing.get(hash);
        if(before!=null&&before.verdict.equals(verdict))return before;
        if(before==null){
            if(existing.size()>=CAPACITY)throw new IOException("Review storage limit reached");
            if(verdict.equals("revoked"))throw new IOException("No existing review to revoke");
        }
        if(before!=null&&before.revision==Integer.MAX_VALUE)throw new IOException("Review revision exhausted");
        return new Record(hash,verdict,Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                before==null?UUID.randomUUID().toString():before.id,before==null?1:before.revision+1);
    }

    static List<Record> recent(Collection<Record> values){
        ArrayList<Record> rows=new ArrayList<>(values);
        rows.sort(Comparator.comparing((Record r)->r.reviewedAt).reversed().thenComparing(r->r.id));
        return rows;
    }
    static Set<String> malicious(Map<String,Record> map){
        Set<String> result=new HashSet<>();
        for(Record row:map.values())if(row.verdict.equals("malicious"))result.add(row.hash);
        return Collections.unmodifiableSet(result);
    }
    static byte[] export(Collection<Record> records)throws IOException{
        if(records.isEmpty()||records.size()>EXPORT_LIMIT)throw new IOException("Choose 1–25 records");
        Set<String> hashes=new HashSet<>(),ids=new HashSet<>();
        StringBuilder json=new StringBuilder("{\"schema\":1,\"product\":\"ThreatIntercept Guard\",\"records\":[");
        boolean first=true;
        for(Record record:records){
            if(!hashes.add(record.hash)||!ids.add(record.id))throw new IOException("Duplicate review");
            if(!first)json.append(',');first=false;json.append(record.json());
        }
        byte[] bytes=json.append("]}\n").toString().getBytes(StandardCharsets.UTF_8);
        if(bytes.length>EXPORT_BYTES)throw new IOException("Export limit exceeded");
        return bytes;
    }
}
