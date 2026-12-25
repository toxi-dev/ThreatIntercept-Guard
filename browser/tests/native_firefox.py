"""Install the exact Mozilla-signed XPI in a disposable Firefox profile.
Only synthetic hostnames mapped to the loopback server are navigated.
No user profile, TLS interception or signature-disabling preferences.
"""
import base64, json, os, pathlib, subprocess, threading, time, urllib.request, urllib.error, tempfile
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header('Content-type','text/html');self.end_headers();self.wfile.write(b'<title>Safe local fixture</title><p>Local test only</p>')
    def log_message(self,*a):pass

def request(path,method='GET',payload=None):
    req=urllib.request.Request('http://127.0.0.1:4449'+path,method=method,data=json.dumps(payload).encode() if payload is not None else None,headers={'Content-Type':'application/json'})
    try:
        with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)['value']
    except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e

def wait(f,seconds=25):
    deadline=time.monotonic()+seconds
    last=None
    while time.monotonic()<deadline:
        try:
            last=f()
            if last:return last
        except RuntimeError as e:last=e
        time.sleep(.5)
    raise RuntimeError(f'Timeout: {last}')

home=pathlib.Path(os.environ['RUNNER_TEMP'])/'guard-firefox-qa'
home.mkdir(exist_ok=True)
addon_id='guard@threatintercept.toxitechnetwork.org'
fixed_uuid='73266472-3fff-4c65-99f9-9705b06be12e'
server=ThreadingHTTPServer(('127.0.0.1',0),H);threading.Thread(target=server.serve_forever,daemon=True).start()
p=subprocess.Popen([os.environ['GECKODRIVER'],'--port','4449','--allow-system-access'],stdout=(home/'driver.log').open('w'),stderr=subprocess.STDOUT)
sid=None
try:
    wait(lambda:request('/status').get('ready'))
    session=request('/session','POST',{'capabilities':{'alwaysMatch':{'browserName':'firefox','moz:firefoxOptions':{'binary':os.environ['FIREFOX'],'args':['-headless'],'prefs':{'extensions.webextensions.uuids':json.dumps({addon_id:fixed_uuid}),'network.proxy.type':0}}}}})
    sid=session['sessionId']; prefix='/session/'+sid
    path=str(pathlib.Path(os.environ['GUARD_XPI']).resolve())
    installed=request(prefix+'/moz/addon/install','POST',{'path':path,'temporary':False})
    assert installed==addon_id,installed
    print('Native Firefox permanent install of exact signed XPI:',installed,flush=True)
    profile=pathlib.Path(session['capabilities']['moz:profile'])
    def execute(script,args=[]):return request(prefix+'/execute/sync','POST',{'script':script,'args':args})
    def async_js(script,args=[]):return request(prefix+'/execute/async','POST',{'script':script,'args':args})
    def go(url):
        if not url.startswith('moz-extension://'):
            return request(prefix+'/url','POST',{'url':url})
        # The WebDriver content navigate endpoint intentionally refuses extension URLs.
        # Open through Firefox's own browser UI in this disposable automation profile.
        request(prefix+'/moz/context','POST',{'context':'chrome'})
        try:execute("gBrowser.selectedBrowser.loadURI(Services.io.newURI(arguments[0]), {triggeringPrincipal:Services.scriptSecurityManager.getSystemPrincipal()});", [url])
        finally:request(prefix+'/moz/context','POST',{'context':'content'})
        wait(lambda:execute("return document.readyState==='complete' && location.href.startsWith(arguments[0])", [url]))
    def screenshot(name):
        data=request(prefix+'/screenshot');(home/name).write_bytes(base64.b64decode(data))
    request(prefix+'/moz/context','POST',{'context':'chrome'})
    try:
        # Use the actual installed add-on UUID, not a guessed profile setting.
        uuid=execute("return JSON.parse(Services.prefs.getStringPref('extensions.webextensions.uuids','{}'))[arguments[0]]", [addon_id])
        assert uuid,uuid
    finally:request(prefix+'/moz/context','POST',{'context':'content'})
    base=f'moz-extension://{uuid}'
    go(base+'/popup.html');wait(lambda:execute("return document.querySelector('#state')?.textContent==='Protection off'"))
    # Test data exists exclusively in the temporary browser; do not visit listed domains.
    rules=[{'id':1,'priority':1,'action':{'type':'redirect','redirect':{'extensionPath':'/blocked.html'}},'condition':{'requestDomains':['fixture-threat.example.org'],'resourceTypes':['main_frame']}},{'id':2,'priority':1,'action':{'type':'block'},'condition':{'requestDomains':['fixture-threat.example.org'],'excludedResourceTypes':['main_frame']}}]
    result=async_js("const done=arguments[arguments.length-1];(window.browser || window.wrappedJSObject.browser).declarativeNetRequest.updateDynamicRules({addRules:arguments[0]}).then(()=>done('ok')).catch(e=>done(String(e)));", [rules])
    assert result=='ok',result
    got=async_js("const done=arguments[arguments.length-1];(window.browser || window.wrappedJSObject.browser).declarativeNetRequest.getDynamicRules().then(done).catch(e=>done(String(e)));")
    assert len(got)==2,got
    for host in ['fixture-threat.example.org','child.fixture-threat.example.org']:
        go(f'http://{host}:{server.server_port}/')
        wait(lambda:execute("return location.href.startsWith(arguments[0])",[base+'/blocked.html']))
        assert 'Navigation intercepted' in execute("return document.querySelector('h1').textContent")
    screenshot('firefox-blocked.png')
    go(f'http://unrelated.example.org:{server.server_port}/')
    assert request(prefix+'/title')=='Safe local fixture'
    go(base+'/popup.html')
    result=async_js("const done=arguments[arguments.length-1];(window.browser || window.wrappedJSObject.browser).declarativeNetRequest.updateDynamicRules({removeRuleIds:[1,2]}).then(()=>done('ok')).catch(e=>done(String(e)));")
    assert result=='ok'
    go(f'http://fixture-threat.example.org:{server.server_port}/');assert request(prefix+'/title')=='Safe local fixture'
    print('Native Firefox signed add-on DNR redirect, child-domain blocking, unrelated fixture, rule removal: PASS',flush=True)
finally:
    if sid:
        try:request('/session/'+sid,'DELETE')
        except Exception:pass
    p.terminate();server.shutdown()
