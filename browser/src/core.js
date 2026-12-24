/* ThreatIntercept Guard. Browser-side, offline URL classification and rule generation. */
(function(root){
  'use strict';
  if(!root.GuardPSL&&typeof module!=='undefined')require('./psl-data');
  const psl=root.GuardPSL;
  if(!psl)throw Error('Missing bundled public suffix safety data');
  function publicSuffix(host){
    if(psl.exception.has(host))return false;
    return psl.exact.has(host)||psl.wildcard.has(host.slice(host.indexOf('.')+1));
  }
  const FEED='https://hole.cert.pl/domains/v2/domains.txt';
  const SOURCE='CERT Polska Dangerous websites Warning List';
  const MAX_BYTES=8*1024*1024, MAX_DOMAINS=200000, CHUNK=160;
  const MIN_FEED=1000, TTL=15*60*1000;
  const TEST_DOMAIN='guard-test.invalid';
  function validDomain(value){
    const s=String(value).trim().toLowerCase().replace(/\.$/,'');
    if(!s || s.length>253 || /[\s\/:@?#%*\\\[\]<>\x00-\x1f]/u.test(s) || s.split('.').length<2) return null;
    let host;
    try{ host=new URL('https://'+s+'/').hostname.toLowerCase(); }catch{return null;}
    if(host.length>253 || /^[0-9.]+$/.test(host) || host.startsWith('['))return null;
    const labels=host.split('.');
    if(labels.length<2 || !/^[a-z][a-z0-9-]*$/.test(labels.at(-1)) ||
       !labels.every(l=>l.length>=1&&l.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l)))return null;
    // Refuse special-use, test and common multi-label registry suffixes.
    const reserved=new Set(['localhost','example.com','example.net','example.org','invalid','local','test','example','onion','arpa','co.uk','org.uk','ac.uk','gov.uk','com.au','net.au','co.nz','co.jp','com.br','com.pl','gov.pl','org.pl','edu.pl','net.pl','com.cn','com.hk','co.in','co.za']);
    if(reserved.has(host)||reserved.has(labels.at(-1))||publicSuffix(host))return null;
    return host;
  }
  function parseFeed(text,{min=MIN_FEED,max=MAX_DOMAINS}={}){
    if(typeof text!=='string'||new TextEncoder().encode(text).length>MAX_BYTES)throw Error('Feed exceeds size limit.');
    const domains=new Set();
    let invalid=0, lines=0;
    for(const raw of text.replace(/^\uFEFF/,'').split(/\r?\n/)){
      const line=raw.trim(); if(!line||line.startsWith('#'))continue;
      lines++;
      const d=validDomain(line);
      if(!d){invalid++;continue;}
      domains.add(d);
      if(domains.size>max)throw Error('Feed exceeds supported domain capacity; previous rules retained.');
    }
    if(domains.size<min||invalid>Math.max(3,lines*.01))throw Error('Feed failed format or minimum-size validation.');
    const out=[...domains].sort();
    Object.defineProperty(out,'details',{value:{lines,invalid,duplicates:lines-invalid-domains.size},enumerable:false});
    return out;
  }
  function blockRules(domains){
    const out=[];
    for(let i=0;i<domains.length;i+=CHUNK){
      const ids=domains.slice(i,i+CHUNK), ruleId=1+2*(i/CHUNK);
      out.push({id:ruleId,priority:1,action:{type:'redirect',redirect:{extensionPath:'/blocked.html'}},condition:{requestDomains:ids,resourceTypes:['main_frame']}});
      out.push({id:ruleId+1,priority:1,action:{type:'block'},condition:{requestDomains:ids,excludedResourceTypes:['main_frame']}});
    }
    return out;
  }
  function allowRules(entries, now=Date.now()){
    return entries.filter(e=>e.until>now).map((e,i)=>({
      id:500001+i,priority:10,action:{type:'allow'},
      condition:{requestDomains:[e.domain],resourceTypes:['main_frame']}
    }));
  }
  function domainMatches(host, set){
    let h=host.toLowerCase().replace(/\.$/,'');
    while(h.includes('.')){if(set.has(h))return h;h=h.slice(h.indexOf('.')+1);}
    return set.has(h)?h:null;
  }
  function inspect(value,set,allows=[],now=Date.now()){
    let u; try{
      const input=String(value).trim();
      if(input.length>4096||(/^[a-z][a-z0-9+.-]*:\/\//i.test(input)&&!/^https?:\/\//i.test(input)))throw Error('Not HTTP(S)');
      u=new URL(/^https?:\/\//i.test(input)?input:'https://'+input);
      if(!['http:','https:'].includes(u.protocol)||!u.hostname)throw Error('Not HTTP(S)');
    }catch{return {status:'invalid',notes:['Enter an HTTP(S) URL or hostname.']};}
    const host=u.hostname.toLowerCase().replace(/\.$/,'');
    if(!host.startsWith('[')&&!host.split('.').every(l=>l.length>=1&&l.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l)))return {status:'invalid',notes:['Enter a valid hostname.']};
    const flagged=domainMatches(host,set);
    const exception=allows.find(e=>e.until>now&&domainMatches(host,new Set([e.domain])));
    const notes=[];
    if(u.username||u.password)notes.push('Embedded credentials are unusual; verify the destination.');
    if(host.includes('xn--'))notes.push('Internationalized domain (punycode); visually inspect for impersonation.');
    if(/^[0-9.]+$/.test(host)||host.startsWith('['))notes.push('IP-literal host instead of a named site.');
    if(u.protocol==='http:')notes.push('Unencrypted HTTP; avoid entering credentials.');
    if(host.length>100||host.split('.').length>6)notes.push('Unusually long or deeply nested hostname.');
    return {host,status:flagged?(exception?'allowed':'listed'):(notes.length?'caution':'unlisted'),notes,source:flagged?SOURCE:null,matched:flagged};
  }
  root.GuardCore={FEED,SOURCE,MAX_BYTES,MAX_DOMAINS,MIN_FEED,TTL,TEST_DOMAIN,validDomain,parseFeed,blockRules,allowRules,domainMatches,inspect};
  if(typeof module!=='undefined')module.exports=root.GuardCore;
})(globalThis);
