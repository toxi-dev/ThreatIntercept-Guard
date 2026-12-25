package org.threatintercept.guard;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

public final class PwnedPasswordsTest{
    static final char[] SYNTHETIC={'g','u','a','r','d','-','t','e','s','t','-','\u00e9','-' ,'2','0','2','6'};
    static String hex(byte[] data){StringBuilder b=new StringBuilder();for(byte x:data)b.append(String.format(Locale.ROOT,"%02X",x&255));return b.toString();}
    static byte[] bytes(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    static void require(boolean value,String what){if(!value)throw new AssertionError(what);}
    static long inspect(String response,String expected,AtomicBoolean cancel)throws Exception{
        char[] input=SYNTHETIC.clone();
        long result=PwnedPasswords.check(input,cancel,(prefix,token)->{
            require(prefix.equals(expected.substring(0,5)),"only correct prefix passed to transport");
            require(prefix.length()==5,"incorrect prefix length");
            for(char c:input)require(c=='\0',"password not cleared before request");
            return new ByteArrayInputStream(bytes(response));
        });
        for(char c:input)require(c=='\0',"password not cleared");
        return result;
    }
    static void invalid(String response,String hash)throws Exception{
        boolean failed=false;try{inspect(response,hash,new AtomicBoolean());}catch(IOException e){failed=true;}
        require(failed,"invalid response accepted");
    }
    public static void main(String[] args)throws Exception{
        String hash=hex(MessageDigest.getInstance("SHA-1").digest(new String(SYNTHETIC).getBytes(StandardCharsets.UTF_8))),suffix=hash.substring(5);
        String other="00000000000000000000000000000000000";
        require(!other.equals(suffix),"test collision");
        require(inspect(other+":0\r\n"+suffix+":53\r\n",hash,new AtomicBoolean())==53,"matching count");
        require(inspect(suffix.toLowerCase(Locale.ROOT)+":0\n",hash,new AtomicBoolean())==0,"padded match zero");
        require(inspect(other+":3",hash,new AtomicBoolean())==0,"no match");
        for(String bad:new String[]{"",other+":\n",other+":-1\n",other+":9223372036854775808\n",other+":1\r"+suffix+":2",suffix+":2\n"+suffix+":3\n",suffix+":1\ninvalid\n",suffix+":1\n\n",other+":1\r",other.substring(1)+":1\n"})invalid(bad,hash);
        require(PwnedPasswords.urlForPrefix(hash.substring(0,5)).toString().equals("https://api.pwnedpasswords.com/range/"+hash.substring(0,5)),"exact official HTTPS endpoint");
        for(String bad:new String[]{"abcde","ABCDE?raw=secret","AAAAA/../BBBBB","1234","123456"}){
            boolean rejected=false;try{PwnedPasswords.urlForPrefix(bad);}catch(IOException e){rejected=true;}require(rejected,"unsafe prefix accepted");
        }
        AtomicBoolean stop=new AtomicBoolean(true);char[] input=SYNTHETIC.clone();
        try{PwnedPasswords.check(input,stop,(p,t)->{throw new AssertionError("cancelled lookup made a request");});throw new AssertionError("cancelled lookup succeeded");}
        catch(InterruptedIOException expected){for(char c:input)require(c=='\0',"cancelled input retained");}
        boolean truncated=false;try{PwnedPasswords.parseRange(new ByteArrayInputStream(bytes(suffix+":1\n")),suffix.toCharArray(),new AtomicBoolean(),800);}catch(IOException expected){truncated=true;}require(truncated,"truncated padded response accepted");
        StringBuilder padded=new StringBuilder();for(int i=0;i<800;i++)padded.append(String.format(Locale.ROOT,"%035X:0\n",i));
        require(PwnedPasswords.parseRange(new ByteArrayInputStream(bytes(padded.toString())),suffix.toCharArray(),new AtomicBoolean(),800)==0,"padded range");
        StringBuilder oversized=new StringBuilder();for(int i=0;i<40001;i++)oversized.append(String.format(Locale.ROOT,"%035X:1\n",i));
        invalid(oversized.toString(),hash);
        System.out.println("PASS: local SHA-1 prefix-only transport, Unicode exact bytes, cleared input before request, padded zero, match/no-match, strict malformed/duplicate/overflow/row limit, fixed HTTPS endpoint, cancellation; no network.");
    }
}
