import base64, hashlib, io, json, os, shutil, subprocess, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
from guard import core, intel, updates, release_config

class IntelTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.patch=patch.object(core,'STATE',self.root/'state');self.patch.start()
        self.fixture=self.root/'safe.txt';self.fixture.write_text('harmless file for review')
        self.sha=hashlib.sha256(self.fixture.read_bytes()).hexdigest()
    def tearDown(self):self.patch.stop();self.tmp.cleanup()
    def test_multi_source_and_review_only(self):
        feed=self.root/'hashes.txt';feed.write_text('# metadata\n'+self.sha+'\tQA benign indicator\n'+self.sha+'\n')
        self.assertEqual(intel.import_file(feed,'Lab A'),1)
        self.assertEqual(intel.import_file(feed,'Lab B'),1)
        self.assertEqual(len(intel.sources()),2)
        found=[];core.scan([self.fixture],core.Engine(),threading.Event(),lambda f,c:found.append(f))
        self.assertEqual(found[0].status,'review');self.assertFalse(found[0].confirmed)
        self.assertTrue(any('Lab A' in e for e in found[0].evidence));self.assertTrue(any('Lab B' in e for e in found[0].evidence))
        with self.assertRaises(ValueError):core.quarantine(found[0])
    def test_local_lookup_exact_provenance_no_network(self):
        with patch.object(intel.urllib.request,"build_opener",side_effect=AssertionError("network lookup")):
            self.assertIn("0 matching",intel.inspect_digest(self.sha))
            intel.replace_source("Published research","Explicit public metadata",(self.sha+"\tHarmless fixture\n").encode())
            result=intel.inspect_digest(self.sha.upper())
            self.assertIn("Published research — Harmless fixture",result)
            self.assertIn("Explicit public metadata",result)
            self.assertIn("Source snapshot SHA-256",result)
            self.assertIn("not confirmed",result)
            self.assertIn("Harmless antivirus test",intel.inspect_digest(core.EICAR_SHA))
            with self.assertRaises(ValueError):intel.inspect_digest("https://example.invalid")
    def test_failed_import_preserves_snapshot(self):
        data=(self.sha+'\n').encode();intel.replace_source('list','test',data)
        with self.assertRaises(ValueError):intel.replace_source('list','test',b'invalid')
        self.assertEqual(intel.sources()[0]['count'],1)
        intel.replace_source('list','test',(hashlib.sha256(b'new').hexdigest()+'\n').encode())
        with intel.snapshot() as db:self.assertEqual(intel.matches(db,self.sha),[])
        self.assertTrue(intel.remove_source('list'));self.assertEqual(intel.sources(),[])
    def test_bazaar_metadata_parse(self):
        data=json.dumps({'query_status':'ok','data':[{'sha256_hash':self.sha,'signature':'QA harmless'}]}).encode()
        self.assertEqual(intel.parse_bazaar(data),{self.sha:'QA harmless'})
        with self.assertRaises(ValueError):intel.parse_bazaar(b'{"query_status":"no_results"}')
    def test_bazaar_request_no_local_hash_or_file(self):
        data=json.dumps({'query_status':'ok','data':[{'sha256_hash':self.sha,'signature':'QA harmless'}]}).encode()
        calls=[]
        class Fake:
            def open(self,req,timeout):calls.append(req);return io.BytesIO(data)
        with patch.object(intel.urllib.request,'build_opener',return_value=Fake()):
            result=intel.update_bazaar('synthetic-key-for-test',threading.Event())
        self.assertIn('1 recent public',result);self.assertEqual(calls[0].method,'POST');self.assertEqual(calls[0].full_url,intel.BAZAAR_URL);self.assertEqual(calls[0].data,b'query=get_recent&selector=100');self.assertNotIn(self.sha.encode(),calls[0].data)
        self.assertNotIn(b'synthetic-key-for-test',intel.db_path().read_bytes())
    def test_malformed_and_nonregular(self):
        for b in (b'',b'1234\n',b'0'*63+b'\n',b'0'*64+b'\t\x00'):
            with self.assertRaises(ValueError):intel.parse_hashes(b)
        with self.assertRaises(ValueError):intel.read_local(self.root)

class UpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        exe=shutil.which('openssl')
        if not exe:raise unittest.SkipTest('OpenSSL command required for disposable release-signing fixture; production verification is stdlib-only')
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name);cls.exe=exe;cls.key=cls.root/'disposable.pem'
        subprocess.run([exe,'genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072','-out',str(cls.key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.n=int(subprocess.check_output([exe,'rsa','-in',str(cls.key),'-noout','-modulus'],stderr=subprocess.DEVNULL).decode().split('=')[1],16)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def sign(self,obj):
        payload=json.dumps(obj,separators=(',',':')).encode();sig=subprocess.run([self.exe,'dgst','-sha256','-sign',str(self.key)],input=payload,capture_output=True,check=True).stdout
        return json.dumps({'payload_b64':base64.b64encode(payload).decode(),'signature_b64':base64.b64encode(sig).decode()}).encode()
    def payload(self):
        return {'schema':1,'product':'ThreatIntercept Guard','platform':'linux-x64','version':'0.3.18','version_code':21,'asset_url':release_config.PUBLISHER_RELEASE_ROOT+'v0.3.18/ThreatIntercept-Guard-0.3.18-Linux-x64.tar.gz','sha256':hashlib.sha256(b'harmless package').hexdigest(),'size':len(b'harmless package')}
    def parse(self,data):return updates.decode_envelope(data,self.n,65537,release_config.ALLOWED_HOSTS,expected_platform='linux-x64')
    def test_signed_valid_signature(self):
        r=self.parse(self.sign(self.payload()));self.assertTrue(r['available']);self.assertEqual(r['version'],'0.3.18')
    def test_windows_installer_manifest(self):
        obj=self.payload();obj.update(platform="windows-x64",asset_url=release_config.PUBLISHER_RELEASE_ROOT+"v0.3.18/ThreatIntercept-Guard-0.3.18-Windows-x64-Setup.exe")
        result=updates.decode_envelope(self.sign(obj),self.n,65537,release_config.ALLOWED_HOSTS,expected_platform="windows-x64")
        self.assertTrue(result["available"]);self.assertTrue(result["artifact"]["name"].endswith("-Setup.exe"))
    def test_tampering_rejected(self):
        a=json.loads(self.sign(self.payload()));p=self.payload();p['size']=100; a['payload_b64']=base64.b64encode(json.dumps(p).encode()).decode()
        with self.assertRaises(ValueError):self.parse(json.dumps(a).encode())
    def test_strict_policy(self):
        for key,value in [('version','0.1.0'),('version_code',1),('size',0),('size',True),('platform','windows-x64'),('asset_url','https://example.org/a.zip'),('asset_url','https://github.com/other/repo/releases/download/v1/ThreatIntercept-Guard-0.3.18-Linux.tar.gz'),('sha256','not-hash')]:
            obj=self.payload();obj[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):self.parse(self.sign(obj))
    def test_current_version(self):
        p=self.payload();p['version']='0.3.17';p['version_code']=20;p['asset_url']=p['asset_url'].replace('0.3.18','0.3.17')
        self.assertFalse(self.parse(self.sign(p))['available'])
    def test_download_correct_and_collision(self):
        art=self.parse(self.sign(self.payload()))['artifact']
        with tempfile.TemporaryDirectory() as tmp:
            p=updates.verified_download(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b'harmless package'))
            self.assertEqual(p.read_bytes(),b'harmless package')
            with self.assertRaises(FileExistsError):updates.verified_download(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b'harmless package'))
    def test_download_wrong_size_hash_cleanup(self):
        art=self.parse(self.sign(self.payload()))['artifact']
        with tempfile.TemporaryDirectory() as tmp:
            for b in (b'wrong',b'x'*len(b'harmless package'),b'x'*100):
                with self.assertRaises(ValueError):updates.verified_download(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b))
                self.assertEqual(list(Path(tmp).iterdir()),[])
    def test_windows_managed_installer_validation(self):
        obj=self.payload()
        obj.update(platform="windows-x64",
                   asset_url=release_config.PUBLISHER_RELEASE_ROOT+"v0.3.18/ThreatIntercept-Guard-0.3.18-Windows-x64-Setup.exe")
        binary=b"MZ harmless installer fixture"
        obj.update(size=len(binary),sha256=hashlib.sha256(binary).hexdigest())
        release=updates.decode_envelope(self.sign(obj),self.n,65537,release_config.ALLOWED_HOSTS,expected_platform="windows-x64")
        with tempfile.TemporaryDirectory() as tmp, patch.object(core,"STATE",Path(tmp)/"state"), patch.object(updates,"platform_key",return_value="windows-x64"), patch.object(core,"elevated",return_value=False), patch.object(core,"windows_owned_by_current_user",return_value=True):
            staged=updates.stage_windows_installer(release,threading.Event(),opener=lambda *a:io.BytesIO(binary))
            self.assertEqual(staged.read_bytes(),binary)
            self.assertEqual(updates.verified_installer_file(staged,release),staged)
            self.assertTrue(staged.parent.name.startswith("install-"))
            cached=updates.stage_windows_installer(release,threading.Event(),opener=lambda *a:(_ for _ in ()).throw(AssertionError("cache redownload")))
            self.assertEqual(staged,cached)
            # Never execute changed installers, outside paths, portable ZIPs or a same-version package.
            staged.write_bytes(b"MZ modified installer")
            with self.assertRaises(ValueError):updates.verified_installer_file(staged,release)
            outside=Path(tmp)/staged.name;outside.write_bytes(binary)
            with self.assertRaises(ValueError):updates.verified_installer_file(outside,release)
            bad=dict(release,available=False)
            with self.assertRaises(ValueError):updates.stage_windows_installer(bad,threading.Event(),opener=lambda *a:io.BytesIO(binary))
            bad=dict(release,artifact=dict(release["artifact"],name="ThreatIntercept-Guard-0.3.18-Windows-x64.zip"))
            with self.assertRaises(ValueError):updates.stage_windows_installer(bad,threading.Event(),opener=lambda *a:io.BytesIO(binary))
            with patch.object(core,"elevated",return_value=True),self.assertRaises(ValueError):updates.windows_update_artifact(release)

    def test_portable_download_reuses_exact_file_only(self):
        art=self.parse(self.sign(self.payload()))['artifact']
        with tempfile.TemporaryDirectory() as tmp:
            p=updates.verified_download_or_reuse(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b'harmless package'))
            cached=updates.verified_download_or_reuse(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:(_ for _ in ()).throw(AssertionError("cache redownload")))
            self.assertEqual(p,cached)
            p.write_bytes(b'wrong')
            with self.assertRaises(FileExistsError):updates.verified_download_or_reuse(art,tmp,threading.Event(),release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b'harmless package'))
            self.assertEqual(p.read_bytes(),b'wrong')

    def test_download_cancel(self):
        art=self.parse(self.sign(self.payload()))['artifact'];c=threading.Event();c.set()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(core.Cancelled):updates.verified_download(art,tmp,c,release_config.ALLOWED_HOSTS,opener=lambda *a:io.BytesIO(b'harmless package'))
            self.assertEqual(list(Path(tmp).iterdir()),[])

if __name__=='__main__':unittest.main()
