package org.threatintercept.guard;
import java.io.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.nio.charset.StandardCharsets;

public final class ScanEngine {
    // Official harmless EICAR test file SHA-256; no executable code is run.
    static final String EICAR_SHA256="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    public static final class Result {
        public final long bytes; public final String sha256, type, status, reason;
        Result(long b,String h,String t,String s,String r){bytes=b;sha256=h;type=t;status=s;reason=r;}
    }
    public static Map<String,String> parseDefinitions(InputStream stream) throws IOException {
        Map<String,String> result=new HashMap<>();
        try(BufferedReader br=new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line; long chars=0; int lines=0;
            while((line=br.readLine())!=null) {
                if(++lines>120000 || (chars+=line.length()+1)>12000000 || line.length()>512) throw new IOException("Definition list exceeds limit.");
                line=line.trim(); if(line.isEmpty()||line.startsWith("#"))continue;
                String[] parts=line.split("[,;\\s]+",2);
                if(!parts[0].matches("(?i)[0-9a-f]{64}")) throw new IOException("Invalid SHA-256 at line "+lines);
                String label=parts.length==2?parts[1].trim():"Imported hash";
                if(label.length()>160)label=label.substring(0,160);
                result.put(parts[0].toLowerCase(Locale.ROOT),label);
                if(result.size()>100000)throw new IOException("Too many definitions");
            }
        }
        if(result.isEmpty())throw new IOException("No SHA-256 definitions");
        return result;
    }
    /** Local user reports are review-only. They never hide stronger independent evidence. */
    static Result reviewed(Result r,Set<String> localMalicious){return reviewed(r,localMalicious,Collections.emptySet());}
    static Result reviewed(Result r,ReviewedPacket.Effective reviews){return reviewed(r,reviews.local,reviews.imported);}
    private static Result reviewed(Result r,Set<String> localMalicious,Set<String> importedMalicious){
        if(!r.status.equals("NO MATCH")||!ReviewedIntel.eligible(r.sha256))return r;
        if(localMalicious.contains(r.sha256))
            return new Result(r.bytes,r.sha256,r.type,"LOCAL REVIEW","Exact SHA-256 matches a locally reviewed report. User-reported, not independently verified. Review only; no automatic removal.");
        if(importedMalicious.contains(r.sha256))
            return new Result(r.bytes,r.sha256,r.type,"IMPORTED REVIEW","Exact SHA-256 matches an imported review claim. The claim is not independently verified or a trusted signature. Review only; no automatic removal.");
        return r;
    }
    private static String hex(byte[] b){char[] h="0123456789abcdef".toCharArray(),out=new char[b.length*2];for(int i=0;i<b.length;i++){out[i*2]=h[(b[i]&255)>>>4];out[i*2+1]=h[b[i]&15];}return new String(out);}
    private static String type(byte[] b,int n){
        if(n>=4 && b[0]==0x7f && b[1]=='E' && b[2]=='L' && b[3]=='F')return "ELF executable";
        if(n>=2 && b[0]=='M' && b[1]=='Z')return "Windows executable";
        if(n>=4 && b[0]=='P' && b[1]=='K' && b[2]==3 && b[3]==4)return "ZIP/APK archive";
        if(n>=4 && b[0]=='%' && b[1]=='P' && b[2]=='D' && b[3]=='F')return "PDF document";
        if(n>=8&&(b[0]&255)==0x89&&b[1]=='P'&&b[2]=='N'&&b[3]=='G')return "PNG image";
        if(n>=2&&(b[0]&255)==0xff&&(b[1]&255)==0xd8)return "JPEG image";
        if(n>=2&&b[0]=='#'&&b[1]=='!')return "Script";
        return "Other/unknown";
    }
    interface ByteProgress {void read(long n);}
    static Result scan(InputStream input,String name,Map<String,String> defs, AtomicBoolean stop) throws Exception {return scan(input,name,defs,stop,n->{});}
    static Result scan(InputStream input,String name,Map<String,String> defs, AtomicBoolean stop,ByteProgress progress) throws Exception {
        MessageDigest sha=MessageDigest.getInstance("SHA-256"); byte[] buf=new byte[65536],header=new byte[16]; int hn=0,r; long total=0;
        while((r=input.read(buf))!=-1) {
            if(stop.get()) throw new InterruptedIOException("Cancelled");
            if(r==0)continue;
            int k=Math.min(r,header.length-hn); if(k>0){System.arraycopy(buf,0,header,hn,k);hn+=k;}
            sha.update(buf,0,r); total+=r;progress.read(total);
        }
        if(stop.get())throw new InterruptedIOException("Cancelled");
        String hash=hex(sha.digest()), t=type(header,hn), lower=name.toLowerCase(Locale.ROOT);
        if(hash.equals(EICAR_SHA256))return new Result(total,hash,t,"TEST SIGNATURE","Official harmless EICAR antivirus test file");
        if(defs.containsKey(hash))return new Result(total,hash,t,"HASH MATCH","Known indicator: "+defs.get(hash)+" (investigate before acting)");
        if((lower.endsWith(".jpg")||lower.endsWith(".png")||lower.endsWith(".pdf")||lower.endsWith(".txt")) && (t.endsWith("executable")||t.equals("Script")))return new Result(total,hash,t,"REVIEW","File extension conceals executable or script header; not proof of malware.");
        if(lower.endsWith(".apk")&&!t.equals("ZIP/APK archive"))return new Result(total,hash,t,"REVIEW","APK extension has unexpected header; file may be invalid.");
        return new Result(total,hash,t,"NO MATCH","No loaded signature matched. Does not prove file is safe.");
    }
}
