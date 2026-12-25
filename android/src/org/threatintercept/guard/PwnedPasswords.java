package org.threatintercept.guard;

import java.io.*;
import java.net.*;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;

/**
 * An explicitly requested Pwned Passwords lookup (HIBP API v3).
 * Only the five-character SHA-1 prefix is passed to the HTTP transport.
 * The remainder is compared on-device and is never persisted or logged.
 */
final class PwnedPasswords {
    static final String HOST="api.pwnedpasswords.com";
    private static final long DEADLINE_NANOS=30_000_000_000L;
    static final int MAX_PASSWORD_CHARS=4096, MAX_BYTES=2_000_000, MAX_ROWS=40_000;

    interface RangeTransport { InputStream open(String prefix, AtomicBoolean cancelled) throws IOException; }

    private PwnedPasswords(){}

    static long check(char[] password, AtomicBoolean cancelled) throws Exception {
        return check(password,cancelled,PwnedPasswords::openRange,800);
    }

    // Package-private seam for fully offline privacy and parser qualification.
    static long check(char[] password, AtomicBoolean cancelled, RangeTransport transport) throws Exception {
        return check(password,cancelled,transport,1);
    }
    private static long check(char[] password, AtomicBoolean cancelled, RangeTransport transport,int minimumRows) throws Exception {
        ByteBuffer encoded=null; byte[] hash=null; char[] suffix=null;
        try {
            if(password==null||password.length==0||password.length>MAX_PASSWORD_CHARS)throw new IOException("Invalid password length");
            checkCancelled(cancelled);
            encoded=StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(password));
            MessageDigest digest=MessageDigest.getInstance("SHA-1");
            digest.update(encoded.asReadOnlyBuffer());
            hash=digest.digest();
            char[] hex="0123456789ABCDEF".toCharArray(), prefix=new char[5];
            suffix=new char[35];
            for(int i=0;i<40;i++){
                int b=hash[i/2]&255;
                char ch=hex[(i&1)==0?b>>>4:b&15];
                if(i<5)prefix[i]=ch;else suffix[i-5]=ch;
            }
            // Drop input and full digest before making any network request.
            Arrays.fill(password,'\0');Arrays.fill(hash,(byte)0);
            wipe(encoded);
            String range=new String(prefix);Arrays.fill(prefix,'\0');
            checkCancelled(cancelled);
            try(InputStream result=transport.open(range,cancelled)){
                return parseRange(result,suffix,cancelled,minimumRows);
            }
        }finally{
            if(password!=null)Arrays.fill(password,'\0');
            if(hash!=null)Arrays.fill(hash,(byte)0);
            if(suffix!=null)Arrays.fill(suffix,'\0');
            wipe(encoded);
        }
    }

    private static void wipe(ByteBuffer buffer){
        if(buffer!=null&&!buffer.isReadOnly()){
            buffer.clear();while(buffer.hasRemaining())buffer.put((byte)0);
        }
    }

    private static void checkCancelled(AtomicBoolean cancelled) throws InterruptedIOException{
        if(cancelled.get()||Thread.currentThread().isInterrupted())throw new InterruptedIOException("Cancelled");
    }

    static URL urlForPrefix(String prefix)throws MalformedURLException{
        if(prefix==null||!prefix.matches("[0-9A-F]{5}"))throw new MalformedURLException("Invalid range prefix");
        return new URL("https",HOST,"/range/"+prefix);
    }

    private static InputStream openRange(String prefix,AtomicBoolean cancelled)throws IOException{
        checkCancelled(cancelled);
        // No redirects, no custom trust manager, no credentials, no request body.
        final HttpsURLConnection https=(HttpsURLConnection)urlForPrefix(prefix).openConnection(Proxy.NO_PROXY);
        https.setRequestMethod("GET");
        https.setInstanceFollowRedirects(false);
        https.setConnectTimeout(10_000);https.setReadTimeout(10_000);
        https.setUseCaches(false);
        https.setRequestProperty("User-Agent","ThreatIntercept-Guard-Android");
        https.setRequestProperty("Add-Padding","true");
        https.setRequestProperty("Accept","text/plain");
        https.setRequestProperty("Accept-Encoding","identity");
        try{
            int code=https.getResponseCode();
            if(code!=200)throw new IOException(code==429?"Service rate limit":"Range unavailable");
            checkCancelled(cancelled);
            String contentType=https.getContentType();
            if(contentType==null||!contentType.toLowerCase(Locale.ROOT).split(";",2)[0].trim().equals("text/plain"))throw new IOException("Unexpected response type");
            String encoding=https.getContentEncoding();
            if(encoding!=null&&!encoding.equalsIgnoreCase("identity"))throw new IOException("Unexpected encoding");
            long length=https.getContentLengthLong();
            if(length>MAX_BYTES)throw new IOException("Range exceeds limit");
            return new FilterInputStream(https.getInputStream()){
                private long readBytes;
                @Override public int read(byte[] b,int off,int len)throws IOException{
                    int n=super.read(b,off,len);if(n>0)readBytes+=n;
                    if(n<0&&length>=0&&readBytes!=length)throw new IOException("Incomplete range response");
                    return n;
                }
                @Override public void close()throws IOException{
                    try{super.close();}finally{https.disconnect();}
                }
            };
        }catch(IOException|RuntimeException e){https.disconnect();throw e;}
    }

    static long parseRange(InputStream response,char[] sought,AtomicBoolean cancelled,int minimumRows)throws IOException{
        if(response==null||sought==null||sought.length!=35)throw new IOException("Invalid range");
        int rows=0,total=0,n=0;
        long found=0,started=System.nanoTime();
        boolean matched=false,cr=false;
        char[] line=new char[56]; // 35 hex suffix + ':' + max 19 decimal digits
        HashSet<String> seen=new HashSet<>();
        BufferedInputStream in=new BufferedInputStream(response,8192);
        try{
            while(true){
                checkCancelled(cancelled);
                if(System.nanoTime()-started>DEADLINE_NANOS)throw new InterruptedIOException("Range timeout");
                int b=in.read();
                if(b<0)break;
                if(++total>MAX_BYTES)throw new IOException("Range exceeds limit");
                if(b=='\r'){if(cr)throw new IOException("Malformed range");cr=true;continue;}
                if(b=='\n'){
                    if(n==0||++rows>MAX_ROWS)throw new IOException("Malformed or excessive range");
                    long count=parseRow(line,n,seen);
                    if(sameSuffix(line,sought)){matched=true;found=count;}
                    n=0;cr=false;continue;
                }
                if(cr||b<33||b>126||n>=line.length)throw new IOException("Malformed range");
                line[n++]=(char)b;
            }
            if(cr)throw new IOException("Incomplete range");
            if(n>0){
                if(++rows>MAX_ROWS)throw new IOException("Range exceeds limit");
                long count=parseRow(line,n,seen);
                if(sameSuffix(line,sought)){matched=true;found=count;}
            }
            if(rows<minimumRows)throw new IOException("Incomplete or unpadded range");
            // Zero-count padding is never presented as a breach.
            return matched?found:0;
        }finally{
            Arrays.fill(line,'\0');seen.clear();
        }
    }

    private static long parseRow(char[] line,int n,HashSet<String> seen)throws IOException{
        if(n<37||n>55||line[35]!=':')throw new IOException("Malformed range row");
        for(int i=0;i<35;i++){
            char c=line[i];if(c>='a'&&c<='f')line[i]=(char)(c-('a'-'A'));
            else if(!(c>='0'&&c<='9')&&!(c>='A'&&c<='F'))throw new IOException("Malformed suffix");
        }
        // The downloaded suffixes are data supplied by HIBP, never the entered password.
        if(!seen.add(new String(line,0,35)))throw new IOException("Duplicate suffix");
        long count=0;
        for(int i=36;i<n;i++){
            int digit=line[i]-'0';
            if(digit<0||digit>9||count>(Long.MAX_VALUE-digit)/10)throw new IOException("Invalid occurrence count");
            count=count*10+digit;
        }
        return count;
    }

    private static boolean sameSuffix(char[] line,char[] sought){
        int diff=0;for(int i=0;i<35;i++)diff|=line[i]^sought[i];return diff==0;
    }
}
