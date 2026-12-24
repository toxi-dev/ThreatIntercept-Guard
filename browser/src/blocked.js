const api=globalThis.browser||globalThis.chrome;
if(window.top===window.self){
  api.runtime.sendMessage({type:'warning'}).catch(()=>{});
}
document.getElementById('back').addEventListener('click',()=>{if(history.length>1)history.back();else location.href='about:blank';});
document.getElementById('settings').addEventListener('click',()=>api.runtime.openOptionsPage());
