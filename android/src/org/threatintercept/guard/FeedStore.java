package org.threatintercept.guard;
import android.content.Context;import android.util.AtomicFile;import org.json.*;import java.io.*;import java.net.*;import javax.net.ssl.HttpsURLConnection;import java.nio.charset.StandardCharsets;import java.util.*;import java.util.concurrent.atomic.AtomicBoolean;
final class FeedStore {
 static final String ESET="https://api.github.com/repos/eset/malware-ioc/git/trees/master?recursive=1", RAW="https://raw.githubusercontent.com/eset/malware-ioc/", META="https://raw.githubusercontent.com/meta/threat-research/main/indicators/tsv/";
 static final String[] IDS={"eset","meta-hashes","meta-apps"};
 static byte[] download(String address,int max,AtomicBoolean stop)throws Exception {
  URL u=new URL(address);if(!u.getProtocol().equals("https")||u.getUserInfo()!=null||u.getPort()!=-1)throw new IOException("HTTPS required");
  HttpsURLConnection c=(HttpsURLConnection)u.openConnection();c.setInstanceFollowRedirects(false);c.setConnectTimeout(12000);c.setReadTimeout(12000);c.setRequestProperty("User-Agent","ThreatIntercept-Guard/0.1.9");c.setUseCaches(false);c.setRequestProperty("Cache-Control","no-cache, no-store, max-age=0");c.setRequestProperty("Accept","application/json, text/plain, */*");
  try {if(c.getResponseCode()!=200)throw new IOException("Server returned HTTP "+c.getResponseCode());if(c.getContentLengthLong()>max)throw new IOException("Download too large");
   try(InputStream s=c.getInputStream();ByteArrayOutputStream o=new ByteArrayOutputStream()){byte[] b=new byte[32768];int n;while((n=s.read(b))!=-1){if(stop.get())throw new InterruptedIOException("Cancelled");if(o.size()+n>max)throw new IOException("Download limit");o.write(b,0,n);}return o.toByteArray();}
  }finally{c.disconnect();}
 }
 final AtomicFile file; JSONObject current=new JSONObject();
 FeedStore(Context c){file=new AtomicFile(new File(c.getFilesDir(),"online-definitions.json"));try{current=new JSONObject(new String(file.readFully(),StandardCharsets.UTF_8));}catch(Exception ignored){}}
 Map<String,String> entries(String id){Map<String,String> out=new HashMap<>();JSONObject entry=current.optJSONObject(id);JSONObject hashes=entry==null?null:entry.optJSONObject("entries");if(hashes!=null){Iterator<String> it=hashes.keys();while(it.hasNext()){String k=it.next();if(id.equals("meta-apps")?k.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"):k.matches(FeedParser.HASH))out.put(k,hashes.optString(k));}}return out;}
 Map<String,String> hashes(){Map<String,String> m=new HashMap<>(entries("eset"));m.putAll(entries("meta-hashes"));return m;}
 Map<String,String> lookup(String hash){
  Map<String,String> out=new LinkedHashMap<>();
  for(String id:new String[]{"eset","meta-hashes"}){
   JSONObject j=current.optJSONObject(id),entries=j==null?null:j.optJSONObject("entries");
   if(entries!=null&&entries.has(hash))out.put(id.equals("eset")?"ESET published sample":"Meta research indicator",entries.optString(hash)+" • Retrieved "+j.optString("date","Unknown"));
  }
  return out;
 }
 String summary(){StringBuilder s=new StringBuilder();for(String id:IDS){JSONObject j=current.optJSONObject(id);s.append(id.equals("eset")?"ESET samples":id.equals("meta-apps")?"Meta app advisories":"Meta file signatures").append(": ");if(j==null)s.append("Not downloaded");else s.append(entries(id).size()).append(" • ").append(j.optString("date"));s.append('\n');}return s.toString().trim();}
 void save(String id,Map<String,String> values)throws Exception {JSONObject next=new JSONObject(current.toString());JSONObject item=new JSONObject();item.put("date",new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm",Locale.US).format(new Date()));item.put("entries",new JSONObject(values));next.put(id,item);byte[] bytes=next.toString().getBytes(StandardCharsets.UTF_8);if(bytes.length>16000000)throw new IOException("Database exceeds size cap");FileOutputStream stream=null;try{stream=file.startWrite();stream.write(bytes);file.finishWrite(stream);current=next;}catch(Exception e){if(stream!=null)file.failWrite(stream);throw e;}}
 Map<String,String> eset(AtomicBoolean stop)throws Exception {
  String revision=new JSONObject(new String(download("https://api.github.com/repos/eset/malware-ioc/commits/master",1000000,stop),StandardCharsets.UTF_8)).getString("sha");if(!revision.matches("[a-f0-9]{40}"))throw new IOException("Invalid revision");JSONObject tree=new JSONObject(new String(download(ESET.replace("master",revision),5_000_000,stop),StandardCharsets.UTF_8));if(tree.optBoolean("truncated"))throw new IOException("ESET file index truncated");
  JSONArray nodes=tree.getJSONArray("tree");List<String> paths=new ArrayList<>();for(int i=0;i<nodes.length();i++){JSONObject n=nodes.getJSONObject(i);String p=n.optString("path");if(n.optString("type").equals("blob")&&p.matches("[a-zA-Z0-9_./-]+/samples\\.sha256")&&!p.contains("..")&&n.optInt("size",-1)>0&&n.optInt("size")<=2_000_000)paths.add(p);}Collections.sort(paths);
  if(paths.isEmpty()||paths.size()>350)throw new IOException("ESET catalog exceeds safety limits");Map<String,String> all=new HashMap<>();for(String p:paths){if(stop.get())throw new InterruptedIOException("Cancelled");all.putAll(FeedParser.eset(download(RAW+revision+"/"+p,2_000_000,stop),"ESET: "+p.substring(0,p.lastIndexOf('/'))));if(all.size()>100000)throw new IOException("Definition limit");}return all;
 }
 Map<String,String> fetch(String id,AtomicBoolean stop)throws Exception {if(id.equals("eset"))return eset(stop);return FeedParser.meta(download(META+(id.equals("meta-apps")?"2022_malicious_mobile_apps.tsv":"2023_05_malware_iocs.tsv"),2_000_000,stop),id.equals("meta-apps"));}
}
