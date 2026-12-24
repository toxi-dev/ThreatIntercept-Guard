const api=globalThis.browser||globalThis.chrome,$=id=>document.getElementById(id);
let state=null,busy=false;
async function request(type,extra={}){
  const r=await api.runtime.sendMessage({type,...extra});if(!r?.ok)throw Error(r?.error||'Guard background unavailable');return r.data;
}
function render(v){
  state=v;const active=v.enabled&&v.loaded>0;
  $('state').textContent=active?(v.stale?'Protection active · stale':'Protection active'):(v.enabled?'Protection not ready':'Protection off');
  $('state').className='status'+(!active||v.stale?' warn':'');
  $('coverage').textContent=v.loaded.toLocaleString()+' listed domains loaded. Phishing-oriented coverage.'+(v.feedDetails?' '+v.feedDetails.invalid+' invalid/shared-suffix entries excluded; '+v.feedDetails.duplicates+' duplicates removed.':'');
  $('updated').textContent=v.lastSuccess?'Last successful update: '+new Date(v.lastSuccess).toLocaleString():'No successful feed update yet.';
  $('toggle').textContent=v.enabled?'Disable protection':'Enable protection';
  $('refresh').disabled=!v.enabled||busy;
  $('error').textContent=v.lastError||'';
  $('warnings').textContent=v.stats.warningPages;$('checks').textContent=v.stats.manualChecks;
  if($('allow-list')){
    $('allow-list').replaceChildren();
    for(const e of v.allows){
      const row=document.createElement('div');row.className='allow';
      const name=document.createElement('span');name.textContent=e.domain+' · until '+new Date(e.until).toLocaleTimeString();
      const b=document.createElement('button');b.textContent='Revoke';b.addEventListener('click',()=>action('revoke',{domain:e.domain}));
      row.append(name,b);$('allow-list').append(row);
    }
    if(!v.allows.length)$('allow-list').textContent='No temporary exceptions.';
  }
}
async function action(type,extra={}){
  if(busy)return;busy=true;$('toggle').disabled=true;$('refresh').disabled=true;
  $('error').textContent=type==='refresh'||type==='enable'?'Working…':'';
  try{render(await request(type,extra));}catch(e){$('error').textContent=e.message;}finally{busy=false;$('toggle').disabled=false;$('refresh').disabled=!state?.enabled;}
}
async function check(){
  try{
    const v=await request('check',{url:$('url').value});
    const label={listed:'Listed: potentially unsafe',allowed:'Listed: temporarily excepted',caution:'Caution: URL characteristics',unlisted:'No match in current list',invalid:'Invalid address'}[v.status];
    $('result').textContent=[label+(v.host?' — '+v.host:''),v.matched?'Listed domain: '+v.matched:'',...v.notes,'A nonmatch does not establish safety.'].filter(Boolean).join('\n');
    $('result').className='small '+(v.status==='listed'?'danger':v.status==='unlisted'?'muted':'warn');
    render(await request('status'));
  }catch(e){$('result').textContent=e.message;}
}
$('toggle').addEventListener('click',()=>{if(!state)return;if(!state.enabled&&!confirm('Enable local protection and periodic downloads of the public CERT Polska list? No visited URLs are sent.'))return;action('enable',{value:!state.enabled});});
$('refresh').addEventListener('click',()=>action('refresh'));
$('check').addEventListener('click',check);
$('url').addEventListener('keydown',e=>{if(e.key==='Enter')check();});
$('current').addEventListener('click',async()=>{try{const [tab]=await api.tabs.query({currentWindow:true,active:true});if(!tab?.url||!/^https?:\/\//i.test(tab.url))throw Error('No HTTP(S) page in this tab. Paste a URL instead.');$('url').value=tab.url;await check();}catch(e){$('result').textContent=e.message;}});
if($('settings'))$('settings').addEventListener('click',e=>{e.preventDefault();api.runtime.openOptionsPage();});
if($('allow'))$('allow').addEventListener('click',()=>{if(confirm('Temporarily permit this listed hostname and its subdomains? It may be dangerous.'))action('allow',{domain:$('exception').value});});
if($('clear-allow'))$('clear-allow').addEventListener('click',()=>action('clear-allow'));
if($('clear-stats'))$('clear-stats').addEventListener('click',()=>action('clear-stats'));
request('status').then(render,e=>$('error').textContent=e.message);
