"""Opt-in loopback DNS filtering; TLS to the user's existing authenticated resolver."""
import ipaddress, re, socket, socketserver, ssl, struct, threading, time, urllib.request, os, tempfile
from pathlib import Path
FEED="https://hole.cert.pl/domains/v2/domains.txt"
RELEASE="https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/browser-v0.1.0"
MAX_BYTES=8*1024*1024
MAX_AGE=7*86400
TEST="guard-test.invalid"
LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
PSL=Path(__file__).parent/"assets/public_suffix_list.dat"
def ascii_host(s):
    return s.rstrip(".").encode("idna").decode("ascii").lower()
def suffixes():
    exact,wild,exception=set(),set(),set()
    for line in PSL.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("//"):continue
        if line.startswith("*."):wild.add(ascii_host(line[2:]))
        elif line.startswith("!"):exception.add(ascii_host(line[1:]))
        else:exact.add(ascii_host(line))
    return exact,wild,exception
def parse_feed(raw,minimum=1000):
    if len(raw)>MAX_BYTES:raise ValueError("Feed too large")
    exact,wild,exception=suffixes()
    out=set();bad=0;total=0
    for line in raw.decode("utf-8-sig").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        total+=1
        try:
            h=ascii_host(line);parts=h.split(".")
            if len(h)>253 or len(parts)<2 or not parts[-1][0].isalpha() or not all(LABEL.fullmatch(p) for p in parts):raise ValueError()
            if parts[-1] in {"invalid","localhost","local","test","example","onion","arpa"} or h in {"example.com","example.org","example.net"} or (h not in exception and (h in exact or ".".join(parts[1:]) in wild)):raise ValueError()
            out.add(h)
            if len(out)>200000:raise OverflowError("Feed exceeds capacity")
        except (ValueError,UnicodeError,IndexError):bad+=1
    if len(out)<minimum or bad>max(3,total*.01):raise ValueError("Feed validation failed; previous list retained")
    return frozenset(out)
class ListStore:
    def __init__(self,path):
        self.path=Path(path);self.domains=frozenset();self.loaded=0
        if self.path.is_file():
            try:
                with self.path.open("rb") as f:self.domains=parse_feed(f.read(MAX_BYTES+1))
                self.loaded=self.path.stat().st_mtime
            except (OSError,ValueError,OverflowError,UnicodeError):pass
    def update(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**kw):raise ValueError("Unexpected feed redirect")
        with urllib.request.build_opener(NoRedirect()).open(FEED,timeout=20) as r:
            raw=r.read(MAX_BYTES+1)
        domains=parse_feed(raw)
        if self.domains and len(domains)<len(self.domains)*.5:raise ValueError("Unexpected list shrink; previous list retained")
        self.path.parent.mkdir(parents=True,exist_ok=True)
        fd,name=tempfile.mkstemp(dir=self.path.parent)
        try:
            with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(name,self.path)
        finally:
            if os.path.exists(name):os.unlink(name)
        self.domains=domains;self.loaded=time.time()
        return len(domains)
    def matches(self,host):
        return host==TEST or (any(".".join(host.split(".")[i:]) in self.domains for i in range(len(host.split(".")))))
    def ready(self):return bool(self.domains) and time.time()-self.loaded<=MAX_AGE
def question(packet):
    if len(packet)<17 or len(packet)>65535:raise ValueError("Malformed query")
    ident,flags,qd,an,ns,ar=struct.unpack("!6H",packet[:12])
    if qd!=1 or an or ns or flags&0xF800:raise ValueError("Unsupported query")
    i=12;labels=[]
    while True:
        n=packet[i];i+=1
        if not n:break
        if n>63 or i+n>len(packet):raise ValueError("Bad DNS name")
        labels.append(packet[i:i+n].decode("ascii").lower());i+=n
        if i>267:raise ValueError("Name too long")
    if len(packet)<i+4:raise ValueError("Missing query type")
    return ".".join(labels),packet[12:i+4]
def error(packet,q,rcode):
    return packet[:2]+struct.pack("!5H",0x8080|(int.from_bytes(packet[2:4],"big")&0x0100)|rcode,1,0,0,0)+q
def read_exact(sock,size):
    data=bytearray()
    while len(data)<size:
        chunk=sock.recv(size-len(data))
        if not chunk:raise OSError("Truncated DNS record")
        data.extend(chunk)
    return bytes(data)
class Resolver:
    def __init__(self,store,ip,hostname):
        self.store=store;self.ip=str(ipaddress.ip_address(ip))
        self.hostname=ascii_host(hostname.strip())
        if not self.hostname or not all(LABEL.fullmatch(p) for p in self.hostname.split(".")):raise ValueError("Enter the resolver's TLS certificate hostname")
        self.port=853;self.ctx=ssl.create_default_context();self.blocked=0;self.forwarded=0;self.errors=0;self.lock=threading.Lock()
    def resolve(self,packet):
        try:host,q=question(packet)
        except (ValueError,UnicodeError,IndexError):return b""
        if self.store.matches(host):
            with self.lock:self.blocked+=1
            return error(packet,q,5)
        try:
            with socket.create_connection((self.ip,self.port),timeout=4) as raw:
                with self.ctx.wrap_socket(raw,server_hostname=self.hostname) as tls:
                    tls.sendall(struct.pack("!H",len(packet))+packet)
                    response=read_exact(tls,struct.unpack("!H",read_exact(tls,2))[0])
            if len(response)<12 or response[:2]!=packet[:2] or not(response[2]&0x80) or response[4:6]!=b'\0\1' or response[12:12+len(q)].lower()!=q.lower():raise ValueError("Mismatched reply")
            with self.lock:self.forwarded+=1
            return response
        except (OSError,ValueError):
            with self.lock:self.errors+=1
            return error(packet,q,2)
class Bounded:
    daemon_threads=True
    slots=threading.BoundedSemaphore(32)
    def process_request(self,request,address):
        if not self.slots.acquire(False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
class UDP(Bounded,socketserver.ThreadingUDPServer):max_packet_size=65535
class TCP(Bounded,socketserver.ThreadingTCPServer):pass
class UHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet,sock=self.request
        response=self.server.resolver.resolve(packet)
        if response:
            if len(response)>512:
                try:_,q=question(packet);response=packet[:2]+struct.pack("!5H",0x8380,1,0,0,0)+q
                except (ValueError,UnicodeError,IndexError):return
            sock.sendto(response,self.client_address)
class THandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            request=read_exact(self.request,struct.unpack("!H",read_exact(self.request,2))[0])
            response=self.server.resolver.resolve(request)
            if response:self.request.sendall(struct.pack("!H",len(response))+response)
        except OSError:pass
class Proxy:
    def __init__(self,resolver,port=5354):
        if not resolver.store.ready():raise ValueError("Refresh the threat list first")
        self.udp=UDP(("127.0.0.1",port),UHandler)
        try:self.tcp=TCP(self.udp.server_address,THandler)
        except BaseException:self.udp.server_close();raise
        self.resolver=resolver;self.port=self.udp.server_address[1]
        for s in (self.udp,self.tcp):
            s.resolver=resolver
            threading.Thread(target=s.serve_forever,daemon=True).start()
    def close(self):
        for s in (self.udp,self.tcp):s.shutdown();s.server_close()
