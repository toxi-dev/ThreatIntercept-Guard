package org.threatintercept.guard;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.IOException;
import java.util.*;

/** The app-private review set is separate from signed research definitions and purge authorization. */
final class ReviewStore {
    private static final String PREF="guard_reviewed_intel", KEY="records_v1", IMPORTED="imported_v1";
    private ReviewStore(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREF,Context.MODE_PRIVATE);}
    static synchronized Map<String,ReviewedIntel.Record> load(Context c)throws IOException{
        try{return ReviewedIntel.load(new HashSet<>(prefs(c).getStringSet(KEY,Collections.emptySet())));}
        catch(RuntimeException e){throw new IOException("Unable to read local review records",e);}
    }
    static synchronized Map<String,ReviewedPacket.Claim> imports(Context c)throws IOException{
        try{return ReviewedPacket.load(new HashSet<>(prefs(c).getStringSet(IMPORTED,Collections.emptySet())));}
        catch(RuntimeException e){throw new IOException("Unable to read imported review claims",e);}
    }
    static synchronized ReviewedPacket.Effective effective(Context c)throws IOException{
        return new ReviewedPacket.Effective(load(c),imports(c));
    }
    static synchronized ReviewedPacket.Merge preview(Context c,List<ReviewedPacket.Claim> packet)throws IOException{
        return ReviewedPacket.merge(load(c),imports(c),packet);
    }
    static synchronized ReviewedPacket.Merge importPacket(Context c,List<ReviewedPacket.Claim> packet,boolean confirmed)throws IOException{
        if(!confirmed)throw new IOException("Explicit import consent required");
        ReviewedPacket.Merge result=preview(c,packet);
        if(result.updated>0){
            Set<String> encoded=new HashSet<>();for(ReviewedPacket.Claim row:result.rows.values())encoded.add(row.persistent());
            if(!prefs(c).edit().putStringSet(IMPORTED,encoded).commit())throw new IOException("Could not save imported review packet");
        }
        return result;
    }
    static synchronized void change(Context c,String hash,String verdict)throws IOException{
        Map<String,ReviewedIntel.Record> rows=load(c);
        ReviewedIntel.Record updated=ReviewedIntel.change(rows,hash,verdict);rows.put(hash,updated);
        Set<String> encoded=new HashSet<>();for(ReviewedIntel.Record row:rows.values())encoded.add(row.persistent());
        if(!prefs(c).edit().putStringSet(KEY,encoded).commit())throw new IOException("Could not save local review");
    }
}
