"""Opt-in native integration check in disposable Chrome for Testing profile.
Only synthetic fixture hostnames are navigated; mapped to loopback.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright,TimeoutError
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import threading,os,time,json
ROOT=Path(__file__).resolve().parents[1]
BROWSER=ROOT/'.test-browsers/chrome-linux64/chrome'
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header('Content-type','text/html');self.end_headers();self.wfile.write(b'<title>Safe local fixture</title><p>Local test only</p>')
    def log_message(self,*args):pass
server=ThreadingHTTPServer(('127.0.0.1',0),H);threading.Thread(target=server.serve_forever,daemon=True).start()
PORT=server.server_port
with TemporaryDirectory(prefix='guard-browser-test-') as tmp,sync_playwright() as p:
    path=str(ROOT/'output/chrome')
    ctx=p.chromium.launch_persistent_context(tmp,executable_path=str(BROWSER),headless=True,ignore_default_args=['--disable-extensions'],args=[
        '--disable-extensions-except='+path,'--load-extension='+path,
        '--host-resolver-rules=MAP fixture-threat.example.org 127.0.0.1, MAP child.fixture-threat.example.org 127.0.0.1, MAP unrelated.example.org 127.0.0.1',
        '--disable-background-networking','--no-default-browser-check','--no-first-run'])
    w=ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event('serviceworker',timeout=20000)
    ext=w.url.split('/')[2];print('Native MV3 service worker loaded; Chrome version',w.evaluate('navigator.userAgent'),flush=True)
    view=ctx.new_page();view.goto(f'chrome-extension://{ext}/popup.html')
    view.locator('#state').wait_for();view.wait_for_function("document.querySelector('#state').textContent==='Protection off'")
    view.on('dialog',lambda dialog:dialog.accept())
    view.locator('#toggle').click()
    try:
        view.wait_for_function("document.querySelector('#state').textContent==='Protection active' || document.querySelector('#error').textContent.length>0 && document.querySelector('#error').textContent!=='Working…'",timeout=35000)
    except TimeoutError:pass
    live=w.evaluate('status()');print('Native live feed status',json.dumps({k:live[k] for k in ('enabled','loaded','lastSuccess','lastError')}),flush=True)
    if live['loaded']>=1000:
        actual=w.evaluate("list().then(s=>[...s][0])")
        view.locator('#url').fill('https://'+actual)
        view.locator('#check').click();view.wait_for_function("document.querySelector('#result').textContent.startsWith('Listed:')")
        print('Native live feed + manual check verified (no listed destination visited)',flush=True)
    else:
        print('Live browser update unavailable; native DNR fixture test continues',flush=True)
    view.screenshot(path=str(ROOT/'output'/'native-popup.png'))
    # A fixture-only rule set on disposable test profile, never installed in distributables.
    w.evaluate("async()=>{await replaceRules(C.blockRules(['fixture-threat.example.org']));await setMeta({...defaults,enabled:true,listed:1,lastSuccess:new Date().toISOString()});await api.alarms.clear('feed-refresh');}")
    view.reload();view.wait_for_function("document.querySelector('#coverage').textContent.includes('1 listed')")
    navigation=ctx.new_page();navigation.goto(f'http://fixture-threat.example.org:{PORT}/',wait_until='domcontentloaded')
    assert navigation.url.startswith(f'chrome-extension://{ext}/blocked.html'),navigation.url
    assert 'Navigation intercepted' in navigation.locator('h1').inner_text()
    navigation.screenshot(path=str(ROOT/'output'/'native-blocked.png'))
    print('Real DNR navigation redirected to local warning page',flush=True)
    sibling=ctx.new_page();sibling.goto(f'http://unrelated.example.org:{PORT}/');assert sibling.title()=='Safe local fixture'
    child=ctx.new_page();child.goto(f'http://child.fixture-threat.example.org:{PORT}/');assert '/blocked.html' in child.url
    print('Descendant blocked; unrelated sibling reached only loopback fixture',flush=True)
    settings=ctx.new_page();settings.goto(f'chrome-extension://{ext}/options.html');settings.on('dialog',lambda d:d.accept())
    settings.locator('#exception').fill('fixture-threat.example.org');settings.locator('#allow').click()
    settings.wait_for_function("document.querySelector('#allow-list').textContent.includes('fixture-threat.example.org')")
    bypass=ctx.new_page();bypass.goto(f'http://fixture-threat.example.org:{PORT}/');assert bypass.title()=='Safe local fixture'
    settings.locator('#clear-allow').click();settings.wait_for_function("document.querySelector('#allow-list').textContent.includes('No temporary exceptions')")
    bypass.goto(f'http://fixture-threat.example.org:{PORT}/');assert '/blocked.html' in bypass.url
    print('Native temporary exception granted on confirmation, then revoked and block restored',flush=True)
    settings.locator('#toggle').click()
    settings.wait_for_function("document.querySelector('#state').textContent==='Protection off'")
    assert w.evaluate("dnr.getDynamicRules().then(r=>r.length)")==0
    bypass.goto(f'http://fixture-threat.example.org:{PORT}/');assert bypass.title()=='Safe local fixture'
    print('Disable removes all native rules; local fixture reachable again',flush=True)
    ctx.close()
server.shutdown()
