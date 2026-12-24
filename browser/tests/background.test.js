const test=require('node:test'), assert=require('node:assert/strict'), vm=require('node:vm'), fs=require('node:fs');
const core=fs.readFileSync(require.resolve('../src/core'),'utf8'), bg=fs.readFileSync(require.resolve('../src/background'),'utf8');
function harness(){
  const local={},session={},alarms=new Map(), listeners={};let dynamic=[],temp=[],response,failDnr=false,requests=[];
  const store=obj=>({get:async k=>({[k]:obj[k]}),set:async v=>{Object.assign(obj,v);}});
  const browser={runtime:{id:'fixture',getURL:p=>'moz-extension://fixture/'+p,onMessage:{addListener:fn=>listeners.message=fn},
    onInstalled:{addListener:fn=>listeners.install=fn},onStartup:{addListener:fn=>listeners.start=fn}},
    storage:{local:store(local),session:store(session)},
    declarativeNetRequest:{
      getDynamicRules:async()=>structuredClone(dynamic), getSessionRules:async()=>structuredClone(temp),
      updateDynamicRules:async({removeRuleIds,addRules})=>{if(failDnr)throw Error('Synthetic native atomic failure');dynamic=dynamic.filter(r=>!removeRuleIds.includes(r.id)).concat(structuredClone(addRules));},
      updateSessionRules:async({removeRuleIds,addRules})=>{temp=temp.filter(r=>!removeRuleIds.includes(r.id)).concat(structuredClone(addRules));}
    },
    alarms:{create:async(n,o)=>alarms.set(n,o),clear:async n=>alarms.delete(n),onAlarm:{addListener:fn=>listeners.alarm=fn}}
  };
  const ctx=vm.createContext({browser,TextEncoder,TextDecoder,URL,AbortController,setTimeout,clearTimeout,console,Date,fetch:async(url,opts)=>{requests.push({url,opts});if(response instanceof Error)throw response;return response;}});
  vm.runInContext(fs.readFileSync(require.resolve('../src/psl-data'),'utf8'),ctx);vm.runInContext(core,ctx);vm.runInContext(bg,ctx);
  let sender={id:'fixture',url:'moz-extension://fixture/options.html'};
  const call=(type,extra={},custom=sender)=>new Promise((resolve,reject)=>{if(!listeners.message({type,...extra},custom,resolve))reject(Error('message refused'));});
  const data=async(type,extra={})=>{const r=await call(type,extra);assert.equal(r.ok,true,r.error);return r.data;};
  return {call,data,listeners,local,session,alarms,requests,get dynamic(){return dynamic;},get temp(){return temp;},set response(x){response=x;},set failDnr(v){failDnr=v;},ctx};
}
function domains(prefix,extra){return [extra,...Array.from({length:1000},(_,i)=>prefix+i+'.test-domain.net')].join('\n')+'\n';}
test('consent, bounded update, atomic replacement and removal of absent domains',async()=>{
  const h=harness();const s0=await h.data('status');
  assert.equal(s0.enabled,false);assert.equal(h.requests.length,0);
  h.response=new Response(domains('fixture-a-','blocked-one.example.org'),{headers:{etag:'"a"'}});
  const first=await h.data('enable',{value:true});
  assert.equal(first.loaded,1001);assert.equal(h.dynamic.length,14);
  assert.equal(h.alarms.get('feed-refresh').periodInMinutes,5);
  assert.equal(h.requests[0].url,'https://hole.cert.pl/domains/v2/domains.txt');
  assert.equal(h.requests[0].opts.credentials,'omit');assert.equal(h.requests[0].opts.redirect,'error');assert.equal(h.requests[0].opts.referrerPolicy,'no-referrer');
  assert.equal((await h.data('check',{url:'https://sub.blocked-one.example.org/'})).status,'listed');
  h.response=new Response(domains('fixture-b-','blocked-two.example.org'),{headers:{etag:'"b"'}});
  const second=await h.data('refresh');assert.equal(second.loaded,1001);
  assert.equal((await h.data('check',{url:'https://blocked-one.example.org/'})).status,'unlisted');
  assert.equal((await h.data('check',{url:'https://blocked-two.example.org/'})).status,'listed');
  assert.equal(h.requests[1].opts.headers['If-None-Match'],'"a"');
});
test('failed update preserves last-known-good DNR and last success',async()=>{
  const h=harness();h.response=new Response(domains('fixture-c-','kept.example.org'));
  const good=await h.data('enable',{value:true}), snapshot=JSON.stringify(h.dynamic);
  h.response=new Response('<html>bad proxy response</html>');
  const bad=await h.data('refresh');assert.ok(bad.lastError);assert.equal(bad.lastSuccess,good.lastSuccess);assert.equal(JSON.stringify(h.dynamic),snapshot);
  h.failDnr=true;h.response=new Response(domains('fixture-d-','new.example.org'));
  const err=await h.data('refresh');assert.ok(err.lastError);assert.equal(JSON.stringify(h.dynamic),snapshot);
  h.failDnr=false;h.response=new Error('Synthetic network error');
  const net=await h.data('refresh');assert.ok(net.lastError);assert.equal(JSON.stringify(h.dynamic),snapshot);
});
test('exceptions scoped to listed child, top-level only, revocable; external messages rejected',async()=>{
  const h=harness();h.response=new Response(domains('fixture-e-','listed.example.org'));await h.data('enable',{value:true});
  await assert.rejects(h.call('allow',{domain:'listed.example.org'},{id:'other',url:'https://example.org/'}));
  const invalid=await h.call('allow',{domain:'unlisted.example.org'});assert.equal(invalid.ok,false);
  const a=await h.data('allow',{domain:'child.listed.example.org'});
  assert.equal(a.allows.length,1);assert.equal(h.temp[0].priority,10);
  assert.equal(h.temp[0].condition.requestDomains[0],'child.listed.example.org');
  assert.equal(h.temp[0].condition.resourceTypes[0],'main_frame');
  assert.equal((await h.data('check',{url:'https://child.listed.example.org/'})).status,'allowed');
  assert.equal((await h.data('check',{url:'https://listed.example.org/'})).status,'listed');
  await h.data('revoke',{domain:'child.listed.example.org'});assert.equal(h.temp.length,0);
  await h.data('allow',{domain:'listed.example.org'});
  h.session.allows[0].until=Date.now()-1;await vm.runInContext('pruneAllows()',h.ctx);assert.equal(h.temp.length,0);
  await h.data('enable',{value:false});assert.equal(h.temp.length,0);assert.equal(h.dynamic.length,0);assert.equal(h.alarms.has('feed-refresh'),false);
});
