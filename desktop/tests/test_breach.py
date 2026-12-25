"""Local and mocked wire contract; no real user password/account or network calls."""
import hashlib
import io
import ssl
import unittest
from unittest.mock import patch
from guard import breach

DEMO="harmless demo fixture for Guard test"
PREFIX,SUFFIX=breach.password_parts(DEMO)
def body(count=123,include=True):
    rows=[f"{n:035X}:0" for n in range(800)]
    if include:rows.append(SUFFIX.lower()+":"+str(count))
    return ("\r\n".join(rows)+"\r\n").encode("ascii")

class Response:
    def __init__(self,data, status=200, headers=None):
        self.data=io.BytesIO(data);self.status=status
        self.headers={"Content-Type":"text/plain; charset=utf-8","Content-Length":str(len(data))}
        if headers:self.headers.update(headers)
    def getheader(self,name):return self.headers.get(name)
    def read1(self,n):return self.data.read(n)
class Connection:
    def __init__(self,response):
        self.response=response;self.requests=[];self.closed=False
    def request(self,method,path,headers):self.requests.append((method,path,headers))
    def getresponse(self):return self.response
    def close(self):self.closed=True

def client(response):
    conn=Connection(response)
    calls=[]
    def factory(host,**kwargs):
        calls.append((host,kwargs))
        return conn
    return breach.RangeClient(connection_factory=factory),conn,calls

class BreachTests(unittest.TestCase):
    def test_hash_exact_utf8_preserves_whitespace(self):
        for pwd in (" password ","aé🔒","abc\n"," "):
            a,b=breach.password_parts(pwd)
            self.assertEqual(a+b,hashlib.sha1(pwd.encode("utf-8"),usedforsecurity=False).hexdigest().upper())
            self.assertEqual(len(a),5)
        for pwd in ("","é"*3000,"\ud800","x"*4097):
            with self.assertRaises(breach.BreachError):breach.password_parts(pwd)
    def test_wire_only_prefix_with_padding_and_tls(self):
        c,conn,calls=client(Response(body()))
        self.assertEqual(c.lookup(PREFIX,SUFFIX),123)
        self.assertTrue(conn.closed)
        self.assertEqual(len(calls),1)
        host,kwargs=calls[0]
        self.assertEqual(host,"api.pwnedpasswords.com")
        self.assertEqual(kwargs["port"],443)
        self.assertTrue(kwargs["context"].check_hostname)
        self.assertEqual(kwargs["context"].verify_mode,ssl.CERT_REQUIRED)
        self.assertEqual(len(conn.requests),1)
        method,path,headers=conn.requests[0]
        self.assertEqual((method,path),("GET","/range/"+PREFIX))
        self.assertEqual(headers["Add-Padding"],"true")
        transmitted=str(conn.requests)
        for forbidden in (DEMO,SUFFIX,PREFIX+SUFFIX):self.assertNotIn(forbidden,transmitted)
        self.assertNotIn("Authorization",headers)
        self.assertNotIn("hibp-api-key",headers)
    def test_negative_and_zero_padding(self):
        for included in (True,False):
            c,_,_=client(Response(body(count=0,include=included)))
            self.assertEqual(c.lookup(PREFIX,SUFFIX),0)
        self.assertIn("not proof",breach.result_text(0))
        self.assertIn("does not prove",breach.result_text(1))
    def test_strict_response_even_after_positive_match(self):
        for malformed in (b"",b"X"*100,body()+b"garbage",body()+SUFFIX.encode()+b":1",
                          body()+b"F"*35+b":-1",body()+b"F"*35+b":1:1",
                          b"A"*breach.MAX_RESPONSE+b"B",b"F"*35+b":1"):
            c,_,_=client(Response(malformed))
            with self.assertRaises(breach.BreachError):c.lookup(PREFIX,SUFFIX)
    def test_redirect_rate_limit_and_timeout_do_not_return_negative(self):
        for status in (301,302,307,404,429,500):
            c,conn,calls=client(Response(body(),status,{"Location":"https://not-an-approved-host.invalid/","Retry-After":"120"}))
            with self.assertRaises(breach.BreachError):c.lookup(PREFIX,SUFFIX)
            self.assertEqual(len(calls),1)
            self.assertTrue(conn.closed)
            with self.assertRaises(breach.BreachError):c.lookup(PREFIX,SUFFIX)
            self.assertEqual(len(calls),1)
        c,conn,_=client(Response(body()))
        with patch.object(conn,"getresponse",side_effect=TimeoutError("secret details")):
            with self.assertRaises(breach.BreachError) as err:c.lookup(PREFIX,SUFFIX)
        self.assertNotIn("secret details",str(err.exception))
        self.assertTrue(conn.closed)
    def test_content_limits_and_exact_request(self):
        for headers in ({"Content-Type":"text/html"},{"Content-Encoding":"gzip"},
                        {"Content-Length":"1"},{"Content-Length":str(breach.MAX_RESPONSE+1)}):
            c,_,_=client(Response(body(),headers=headers))
            with self.assertRaises(breach.BreachError):c.lookup(PREFIX,SUFFIX)
        c,_,calls=client(Response(body()))
        for invalid in ("",PREFIX+"/x","a"*5,PREFIX+"?password="+DEMO):
            with self.assertRaises(breach.BreachError):c.lookup(invalid,SUFFIX)
        self.assertEqual(calls,[])
    def test_official_account_handoff_has_no_identifier(self):
        self.assertEqual(breach.ACCOUNT_CHECK_URL,"https://haveibeenpwned.com/")
