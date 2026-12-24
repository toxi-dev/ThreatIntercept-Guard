/* Browser-managed DNR blocks without exposing every request to JavaScript. */
if(typeof importScripts==='function'&&!globalThis.GuardCore)importScripts('psl-data.js','core.js');
const C=globalThis.GuardCore, api=globalThis.browser||globalThis.chrome;
const dnr=api.declarativeNetRequest;
const defaults={enabled:false,lastSuccess:null,lastAttempt:null,lastError:null,etag:null,modified:null,listed:0,feedDetails:null};
const zeroStats={manualChecks:0,warningPages:0};
let chain=Promise.resolve(), cached=null;
function serialize(fn){const run=chain.then(fn,fn);chain=run.catch(()=>{});return run;}
async function meta(){return {...defaults,...(await api.storage.local.get('feed')).feed};}
async function setMeta(m){await api.storage.local.set({feed:m});}
async function stats(){return {...zeroStats,...(await api.storage.local.get('stats')).stats};}
async function increment(key){const v=await stats();v[key]=(Number.isSafeInteger(v[key])?v[key]:0)+1;await api.storage.local.set({stats:v});}
async function list(){
  if(!cached){const rules=await dnr.getDynamicRules();cached=new Set(rules.filter(r=>r.id>0&&r.id<100000&&r.action.type==='redirect').flatMap(r=>r.condition.requestDomains||[]));}
  return cached;
}
async function replaceRules(rules){
  const old=await dnr.getDynamicRules();
  await dnr.updateDynamicRules({removeRuleIds:old.map(r=>r.id),addRules:rules});
  cached=null;
}
async function currentAllows(){
  const v=(await api.storage.session.get('allows')).allows;
  return Array.isArray(v)?v.filter(e=>C.validDomain(e.domain)===e.domain&&Number.isFinite(e.until)&&e.until>Date.now()).slice(0,100):[];
}
async function updateAllows(v){
  const old=(await dnr.getSessionRules()).filter(r=>r.id>=500001&&r.id<500200);
  await dnr.updateSessionRules({removeRuleIds:old.map(r=>r.id),addRules:C.allowRules(v)});
  await api.storage.session.set({allows:v});
}
async function pruneAllows(){
  const clean=await currentAllows();
  await updateAllows(clean);
}
async function feedDownload(m){
  const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),25000);
  try{
    const headers={};
    if(m.etag)headers['If-None-Match']=m.etag;
    if(m.modified)headers['If-Modified-Since']=m.modified;
    const r=await fetch(C.FEED,{method:'GET',headers,credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',signal:controller.signal});
    if(r.status===304){if(!(await list()).size)throw Error('No existing rules to validate.');return null;}
    if(!r.ok)throw Error('Feed HTTP '+r.status);
    const declared=Number(r.headers.get('content-length')||0);
    if(declared>C.MAX_BYTES)throw Error('Feed exceeds byte limit.');
    if(!r.body)throw Error('Empty feed body.');
    const reader=r.body.getReader(), chunks=[];
    let size=0;
    try {
      while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>C.MAX_BYTES){await reader.cancel();throw Error('Feed exceeds byte limit.');}chunks.push(value);}
    }finally{reader.releaseLock();}
    const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
    return {domains:C.parseFeed(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),etag:r.headers.get('etag'),modified:r.headers.get('last-modified')};
  }finally{clearTimeout(timer);}
}
async function refresh(){
  let m=await meta();if(!m.enabled)return;
  m={...m,lastAttempt:new Date().toISOString(),lastError:null};await setMeta(m);
  try{
    const snapshot=await feedDownload(m);
    if(snapshot){
      // A severe shrink may indicate a truncated response; preserve known-good rules.
      const prior=(await list()).size;
      if(prior>=C.MIN_FEED&&snapshot.domains.length<prior*.5)throw Error('Unexpected feed shrink; last successful rules retained.');
      await replaceRules(C.blockRules(snapshot.domains));
      m={...m,listed:snapshot.domains.length,feedDetails:snapshot.domains.details,etag:snapshot.etag,modified:snapshot.modified};
    }
    m.lastSuccess=new Date().toISOString();await setMeta(m);
  }catch(e){m.lastError=String(e?.message||'Update failed').slice(0,180);await setMeta(m);}
}
async function enable(value){
  if(value){
    const m=await meta();await setMeta({...m,enabled:true});
    await api.alarms.create('feed-refresh',{periodInMinutes:5});await refresh();
  }else{
    await api.alarms.clear('feed-refresh');await replaceRules([]);await updateAllows([]);
    await setMeta({...defaults});
  }
}
async function startup(){
  const m=await meta();
  await pruneAllows();
  await api.alarms.create('allow-expiry',{periodInMinutes:1});
  if(m.enabled){
    await api.alarms.create('feed-refresh',{periodInMinutes:5});
    if(!m.lastSuccess||Date.now()-Date.parse(m.lastSuccess)>5*60*1000)await refresh();
  }else{
    await api.alarms.clear('feed-refresh');
    // No persistent blocking when disabled.
    if((await list()).size)await replaceRules([]);
  }
}
async function status(){
  const m=await meta(), loaded=(await list()).size;
  return {...m,loaded,allows:await currentAllows(),stats:await stats(),source:C.SOURCE,sourceUrl:C.FEED,
    stale:!!m.lastSuccess&&(Date.now()-Date.parse(m.lastSuccess)>24*60*60*1000)};
}
async function allow(domain){
  const validated=C.validDomain(domain);
  if(!validated)throw Error('Enter a valid listed domain.');
  const set=await list();
  const match=C.domainMatches(validated,set);
  if(!match)throw Error('That domain is not currently listed.');
  const entries=(await currentAllows()).filter(e=>e.domain!==validated);
  if(entries.length>=100)throw Error('Temporary exception limit reached.');
  entries.push({domain:validated,until:Date.now()+C.TTL});
  await api.alarms.create('allow-expiry',{periodInMinutes:1});
  await updateAllows(entries);
}
function permitted(sender,blocked=false){
  if(sender.id!==api.runtime.id||typeof sender.url!=='string')return false;
  const allowed=blocked?['blocked.html']:['popup.html','options.html'];
  return allowed.some(p=>sender.url.split(/[?#]/)[0]===api.runtime.getURL(p)) && (!blocked || sender.frameId===0);
}
api.runtime.onMessage.addListener((msg,sender,sendResponse)=>{
  if(!msg||typeof msg.type!=='string')return false;
  if(!permitted(sender,msg.type==='warning'))return false;
  serialize(async()=>{
    switch(msg.type){
      case 'status':return status();
      case 'enable':await enable(msg.value===true);return status();
      case 'refresh':await refresh();return status();
      case 'check':{
        const result=C.inspect(msg.url,await list(),await currentAllows());await increment('manualChecks');return result;
      }
      case 'allow':await allow(msg.domain);return status();
      case 'revoke':await updateAllows((await currentAllows()).filter(e=>e.domain!==msg.domain));return status();
      case 'clear-allow':await updateAllows([]);return status();
      case 'clear-stats':await api.storage.local.set({stats:zeroStats});return status();
      case 'warning':await increment('warningPages');return {ok:true};
      default:throw Error('Unknown action');
    }
  }).then(data=>sendResponse({ok:true,data}),error=>sendResponse({ok:false,error:String(error?.message||'Action failed').slice(0,180)}));
  return true;
});
api.alarms.onAlarm.addListener(a=>{
  if(a.name==='feed-refresh')serialize(refresh).catch(()=>{});
  if(a.name==='allow-expiry')serialize(pruneAllows).catch(()=>{});
});
api.runtime.onInstalled.addListener(()=>serialize(startup).catch(()=>{}));
api.runtime.onStartup.addListener(()=>serialize(startup).catch(()=>{}));
