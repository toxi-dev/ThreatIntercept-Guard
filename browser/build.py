#!/usr/bin/env python3
"""Build variant manifests and reproducible archives. Does not publish or sign."""
from pathlib import Path
import json,shutil,zipfile,hashlib
base=Path(__file__).parent
version='0.1.0'
for browser in ('chrome','firefox'):
    dst=base/'output'/browser
    if dst.exists(): shutil.rmtree(dst)
    shutil.copytree(base/'src',dst)
    icons={str(n):f'icons/guard-icon-{n}.png' for n in (16,32,48,128)}
    m={
      'manifest_version':3,'name':'ThreatIntercept Guard','version':version,
      'description':'Local-first phishing and unsafe-domain protection with opt-in public warning-list updates.',
      'icons':icons,'action':{'default_title':'ThreatIntercept Guard','default_popup':'popup.html','default_icon':icons},
      'permissions':['storage','alarms','declarativeNetRequest'],
      'host_permissions':['http://*/*','https://*/*'],
      'options_ui':{'page':'options.html','open_in_tab':True},
      'web_accessible_resources':[{'resources':['blocked.html'],'matches':['http://*/*','https://*/*']}],
      'declarative_net_request':{'rule_resources':[{'id':'empty','enabled':True,'path':'empty-rules.json'}]}
    }
    if browser=='chrome':
        m['minimum_chrome_version']='120';m['background']={'service_worker':'background.js'}
    else:
        m['background']={'scripts':['psl-data.js','core.js','background.js']}
        m['browser_specific_settings']={'gecko':{'id':'guard@threatintercept.toxitechnetwork.org','strict_min_version':'133.0','data_collection_permissions':{'required':['none']}}}
    (dst/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')
    for f in ('README.md','PRIVACY.md','NOTICE.md','LICENSE'):
        shutil.copy(base/f,dst/f)
    extension='xpi' if browser=='firefox' else 'zip'
    path=base/'output'/f'ThreatIntercept-Guard-{browser}-{version}-{"unsigned" if browser=="firefox" else "unpacked"}.{extension}'
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
      for f in sorted(dst.rglob('*')):
        if f.is_file():
          info=zipfile.ZipInfo(f.relative_to(dst).as_posix(),(2026,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o644<<16
          z.writestr(info,f.read_bytes())
    print(path.name,hashlib.sha256(path.read_bytes()).hexdigest())
