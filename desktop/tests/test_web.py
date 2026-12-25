"""Loopback-only wire tests, an ephemeral synthetic TLS authority, no malware or Internet."""
import os, socket, ssl, struct, tempfile, time, unittest, threading, subprocess
from pathlib import Path
from unittest.mock import patch
from guard import web
def q(domain):
    return struct.pack("!6H",12,0x0100,1,0,0,0)+b"".join(bytes([len(s)])+s.encode() for s in domain.split("."))+b"\x00\x00\x01\x00\x01"
def tcp_query(port,packet):
    with socket.create_connection(("127.0.0.1",port),timeout=3) as c:
        c.sendall(struct.pack("!H",len(packet))+packet)
        return web.read_exact(c,struct.unpack("!H",web.read_exact(c,2))[0])
class TestWeb(unittest.TestCase):
    def test_domain_boundaries_and_public_suffix(self):
        data=b"blocked.sample.net\n"
        self.assertEqual(web.parse_feed(data,minimum=1),{"blocked.sample.net"})
        for d in [b"co.uk",b"github.io",b"com",b"example.com",b"*.*.co.uk"]:
            with self.assertRaises(ValueError):web.parse_feed(d,minimum=1)
        with tempfile.TemporaryDirectory() as h:
            s=web.ListStore(Path(h)/"list");s.domains=web.parse_feed(data,minimum=1);s.loaded=time.time()
            self.assertTrue(s.matches("a.blocked.sample.net"));self.assertFalse(s.matches("notblocked.sample.net"));self.assertFalse(s.matches("blocked.sample.net.example.org"))
            s.loaded-=web.MAX_AGE+1
            self.assertFalse(s.ready());self.assertTrue(s.matches("blocked.sample.net"));self.assertTrue(s.matches(web.TEST))
    def test_offline_link_inspection(self):
        with tempfile.TemporaryDirectory() as h:
            s=web.ListStore(Path(h)/"list");s.domains=frozenset({"blocked.sample.net"});s.loaded=time.time()
            with patch("socket.create_connection",side_effect=AssertionError("network forbidden")),patch("socket.getaddrinfo",side_effect=AssertionError("DNS forbidden")):
                out=web.inspect_link("http://user:secret@sub.blocked.sample.net:8080/path?token=private",s)
                for phrase in ("Destination: sub.blocked.sample.net","WARNING:","before @","Plain HTTP","Non-default port"):self.assertIn(phrase,out)
                for secret in ("secret","token","private"):self.assertNotIn(secret,out)
                self.assertIn("Not listed",web.inspect_link("notblocked.sample.net",s))
                self.assertIn("punycode",web.inspect_link("https://xn--bcher-kva.example",s))
                self.assertIn("IP address",web.inspect_link("https://192.0.2.1",s))
                self.assertIn("IP address",web.inspect_link("https://[2001:db8::1]",s))
                s.loaded=time.time()+3600
                self.assertIn("stale",web.inspect_link("safe.sample.net",s))
                s.domains=frozenset()
                self.assertIn("before @",web.inspect_link("https://account@safe.sample.net",s))
                for bad in ("file:///tmp/x","https://blocked.sample.net\\@safe.sample.net","https://blocked.sample.net/%20\n","https://safe.sample.net@x@blocked.sample.net","https://%62locked.sample.net","https://safe.sample.net:0","https://safe.sample.net:65536","https://safe.sample.net:+443","https://0177.0.0.1","https://0x7f.0x0.0x0.0x1","https://faß.example"):
                    with self.subTest(bad=bad),self.assertRaises(ValueError):web.inspect_link(bad,s)
    def test_bad_upstream_fails_closed(self):
        with tempfile.TemporaryDirectory() as h:
            s=web.ListStore(Path(h)/"list")
            r=web.Resolver(s,"127.0.0.1","resolver.synthetic")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0));r.port=sock.getsockname()[1]
                self.assertEqual(r.resolve(q("safe.sample.net"))[3]&15,2)
            self.assertEqual(r.errors,1)
    @unittest.skipUnless(os.name!="nt","Ephemeral test cert uses Linux openssl CLI; cross-platform wire test covered below.")
    def test_wire_tls(self):
        with tempfile.TemporaryDirectory() as h:
            path=Path(h);s=web.ListStore(path/"list");s.domains=frozenset({"blocked.sample.net"});s.loaded=time.time()
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=resolver.synthetic","-addext","subjectAltName=DNS:resolver.synthetic","-keyout",str(path/"key.pem"),"-out",str(path/"cert.pem")],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(path/"cert.pem",path/"key.pem")
            server=socket.socket();server.bind(("127.0.0.1",0));server.listen(4);server.settimeout(4)
            count=[]
            def run():
                try:
                    for _ in range(2):
                        conn,_=server.accept()
                        try:
                            with ctx.wrap_socket(conn,server_side=True) as tls:
                                request=web.read_exact(tls,struct.unpack("!H",web.read_exact(tls,2))[0]);count.append(request)
                                name,question=web.question(request)
                                answer=web.error(request,question,0)
                                tls.sendall(struct.pack("!H",len(answer))+answer)
                        except ssl.SSLError:pass
                finally:server.close()
            th=threading.Thread(target=run,daemon=True);th.start()
            r=web.Resolver(s,"127.0.0.1","resolver.synthetic");r.ctx=ssl.create_default_context(cafile=str(path/"cert.pem"));r.port=server.getsockname()[1]
            p=web.Proxy(r,port=0)
            try:
                self.assertEqual(tcp_query(p.port,q("sub.blocked.sample.net"))[3]&15,5)
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                    u.settimeout(3);u.sendto(q("notblocked.sample.net"),("127.0.0.1",p.port));self.assertEqual(u.recv(4096)[3]&15,0)
                self.assertEqual(len(count),1)
                r.hostname="wrong.synthetic"
                self.assertEqual(tcp_query(p.port,q("safe.sample.net"))[3]&15,2)
                self.assertEqual(r.blocked,1);self.assertEqual(r.forwarded,1);self.assertEqual(r.errors,1)
            finally:p.close();th.join(timeout=5)
    def test_wire_block_no_upstream(self):
        with tempfile.TemporaryDirectory() as h:
            s=web.ListStore(Path(h)/"list");s.domains=frozenset({"blocked.sample.net"});s.loaded=time.time()
            r=web.Resolver(s,"127.0.0.1","resolver.synthetic")
            p=web.Proxy(r,port=0)
            try:
                self.assertEqual(tcp_query(p.port,q("sub.blocked.sample.net"))[3]&15,5)
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                    u.settimeout(3);u.sendto(q(web.TEST),("127.0.0.1",p.port));self.assertEqual(u.recv(512)[3]&15,5)
                self.assertEqual(r.blocked,2)
            finally:p.close()
if __name__=="__main__":unittest.main()
