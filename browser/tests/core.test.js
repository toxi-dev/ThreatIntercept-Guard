const test=require('node:test'),assert=require('node:assert/strict');
const C=require('../src/core');
test('validates hostnames and rejects wildcard, URLs, path, control, IP, reserved, suffix',()=>{
  assert.equal(C.validDomain('  Example-Protection.COM. '),'example-protection.com');
  assert.equal(C.validDomain('bücher.de'),'xn--bcher-kva.de');
  assert.equal(C.validDomain('site.github.io'),'site.github.io');
  for(const s of ['*.bad.com','http://bad.com','bad.com/path','bad.com@a.co','bad.com?x','bad.com\u0000','1.2.3.4','::1','com','co.uk','github.io','pages.dev','a.ck','site.invalid','example.com','bad..com','-bad.com','bad-.com','bad.com:443'])assert.equal(C.validDomain(s),null,s);
});
test('deduplicates and bounds data and rejects malformed/empty responses',()=>{
  assert.deepEqual(C.parseFeed('  alpha-defense.com\r\n # comment\nALPHA-DEFENSE.COM\n beta-defense.com\n',{min:2}),['alpha-defense.com','beta-defense.com']);
  assert.throws(()=>C.parseFeed('',{min:1}));
  assert.throws(()=>C.parseFeed('<html>error</html>',{min:1}));
  assert.throws(()=>C.parseFeed('alpha-defense.com\nbeta-defense.com',{min:1,max:1}));
  assert.throws(()=>C.parseFeed('x'.repeat(C.MAX_BYTES+1)));
});
test('domain matching covers descendants not unrelated lookalikes or parent',()=>{
  const s=new Set(['marked.demo.invalid']);
  assert.equal(C.domainMatches('a.marked.demo.invalid',s),'marked.demo.invalid');
  for(const h of ['notmarked.demo.invalid','demo.invalid','marked.demo.invalid.other'])assert.equal(C.domainMatches(h,s),null);
});
test('chunked browser rules, consistent ID, warning main frame and other requests blocked',()=>{
  const ds=Array.from({length:321},(_,i)=>'seed-'+i+'.demo.invalid');
  const r=C.blockRules(ds);
  assert.equal(r.length,6);assert.equal(new Set(r.map(i=>i.id)).size,6);
  assert.equal(r[0].action.redirect.extensionPath,'/blocked.html');
  assert.deepEqual(r[0].condition.resourceTypes,['main_frame']);
  assert.deepEqual(r[1].condition.excludedResourceTypes,['main_frame']);
  assert.equal(r.filter(i=>i.action.type==='redirect').flatMap(i=>i.condition.requestDomains).length,321);
});
test('local inspection distinguishes listed, exceptions, heuristics and nonmatch',()=>{
  const set=new Set(['known-threat.invalid']),now=1234;
  assert.equal(C.inspect('https://known-threat.invalid/path',set,[],now).status,'listed');
  assert.equal(C.inspect('https://sub.known-threat.invalid',set,[{domain:'known-threat.invalid',until:now+1}],now).status,'allowed');
  assert.equal(C.inspect('https://known-threat.invalid',set,[{domain:'known-threat.invalid',until:now}],now).status,'listed');
  assert.equal(C.inspect('https://normal.invalid',set).status,'unlisted');
  assert.equal(C.inspect('http://normal.invalid',set).status,'caution');
  assert.equal(C.inspect('https://192.0.2.1',set).status,'caution');
  assert.equal(C.inspect('https://name:secret@safe.invalid',set).status,'caution');
  assert.equal(C.inspect('https://xn--bcher-kva.de',set).status,'caution');
  assert.equal(C.inspect('https://!',set).status,'invalid');
});
test('session exception priority and expiration',()=>{
  const r=C.allowRules([{domain:'alpha-defense.com',until:1000},{domain:'beta-defense.com',until:1001}],1000);
  assert.equal(r.length,1);assert.equal(r[0].priority,10);
  assert.equal(r[0].action.type,'allow');assert.deepEqual(r[0].condition.resourceTypes,['main_frame']);
});
