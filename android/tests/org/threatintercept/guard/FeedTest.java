package org.threatintercept.guard;
import java.nio.charset.StandardCharsets;import java.util.*;import java.io.*;
public final class FeedTest {
 static byte[] b(String s){return s.getBytes(StandardCharsets.UTF_8);}
 static void ok(boolean b){if(!b)throw new AssertionError();}
 public static void main(String[] args)throws Exception {
  String h="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  ok(FeedParser.eset(b(h+"\n"+h.toUpperCase(Locale.ROOT)+"\n"),"ESET").size()==1);
  try{FeedParser.eset(b(h+"\ninvalid\n"),"ESET");throw new AssertionError("accepted invalid hash");}catch(IOException good){}
  String t="indicator_type\tindicator_value\tcomment\tds\n";
  ok(FeedParser.meta(b(t+"sha256\t"+h+"\tSample\t2023-05-03\nurl\thttps://example.invalid\tURL\t2023-05-03\n"),false).size()==1);
  ok(FeedParser.meta(b(t+"android_package_name\tcom.example.fixture\tApp\t2022-10-03\nsha256\t"+h+"\tOther\t2022-10-03\n"),true).containsKey("com.example.fixture"));
  try{FeedParser.meta(b(t+"sha256\tnot-hash\tSample\t2023-05-03\n"),false);throw new AssertionError("accepted invalid hash");}catch(IOException good){}
  System.out.println("Feed parsers: exact SHA256 deduplication, malicious-only type gating, app advisories separated, malformed feed rejected");
 }
}
