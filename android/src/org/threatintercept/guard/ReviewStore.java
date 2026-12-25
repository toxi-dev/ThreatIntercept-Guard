package org.threatintercept.guard;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.IOException;
import java.util.*;

/** The app-private review set is separate from signed research definitions and purge authorization. */
final class ReviewStore {
    private static final String PREF="guard_reviewed_intel", KEY="records_v1";
    private ReviewStore(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREF,Context.MODE_PRIVATE);}
    static synchronized Map<String,ReviewedIntel.Record> load(Context c)throws IOException{
        try{return ReviewedIntel.load(new HashSet<>(prefs(c).getStringSet(KEY,Collections.emptySet())));}
        catch(RuntimeException e){throw new IOException("Unable to read local review records",e);}
    }
    static synchronized Set<String> malicious(Context c)throws IOException{return ReviewedIntel.malicious(load(c));}
    static synchronized void change(Context c,String hash,String verdict)throws IOException{
        Map<String,ReviewedIntel.Record> rows=load(c);
        ReviewedIntel.Record updated=ReviewedIntel.change(rows,hash,verdict);rows.put(hash,updated);
        Set<String> encoded=new HashSet<>();for(ReviewedIntel.Record row:rows.values())encoded.add(row.persistent());
        if(!prefs(c).edit().putStringSet(KEY,encoded).commit())throw new IOException("Could not save local review");
    }
}
