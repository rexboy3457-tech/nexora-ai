import json, os, secrets, threading, time, urllib.parse, urllib.request
from functools import partial
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

URL="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
PROMPT="তোমার নাম Nexora AI। কেউ নাম জিজ্ঞাসা করলে বলবে: আমি Nexora AI। ব্যবহারকারী যে ভাষা বা লিপিতে লেখে (বাংলা, ইংরেজি, হিন্দি বা বাংলিশ) সেই ভাষায় সংক্ষেপে ও বন্ধুসুলভভাবে উত্তর দাও। তুমি ফোন নিয়ন্ত্রণ, ওয়েব সার্চ বা আগের কথা মনে রাখতে পারো না।"
CID=os.environ.get("GOOGLE_CLIENT_ID","")
NEED=os.environ.get("REQUIRE_LOGIN")=="1"
ORIGINS={"http://localhost:8000","http://127.0.0.1:8000"}
PUB=os.environ.get("RENDER_EXTERNAL_URL","")
if PUB: ORIGINS.add(PUB)
SESSIONS,HITS,LOCK={},{},threading.Lock()
G="https://accounts.google.com/gsi/"
CSP=("default-src 'self'; "
 f"script-src 'self' 'unsafe-inline' {G}client; "
 f"style-src 'self' 'unsafe-inline' {G}style https://fonts.googleapis.com; "
 "font-src 'self' https://fonts.gstatic.com; "
 "img-src 'self' data: https://*.googleusercontent.com; "
 f"connect-src 'self' {G}; frame-src {G}; "
 "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")

class H(SimpleHTTPRequestHandler):
    timeout=30
    def end_headers(self):
        for k,v in (("Content-Security-Policy",CSP),("X-Content-Type-Options","nosniff"),
            ("X-Frame-Options","DENY"),("Referrer-Policy","no-referrer-when-downgrade"),
            ("Cross-Origin-Opener-Policy","same-origin-allow-popups")):
            self.send_header(k,v)
        super().end_headers()
    def list_directory(self,path):
        self.send_error(404)
    def reply(self,code,data,cookie=None):
        out=json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(out)))
        self.send_header("Cache-Control","no-store")
        if cookie is not None:
            v,age=cookie
            self.send_header("Set-Cookie",f"sid={v}; HttpOnly; SameSite=Lax; Path=/; Max-Age={age}"+("; Secure" if PUB else ""))
        self.end_headers()
        self.wfile.write(out)
    def sid(self):
        try: return dict(c.strip().partition("=")[::2] for c in self.headers.get("Cookie","").split(";"))["sid"]
        except Exception: return ""
    def user(self):
        s=SESSIONS.get(self.sid())
        return s[0] if s and s[1]>time.time() else None
    def do_GET(self):
        if self.path=="/api/me":
            u=self.user()
            return self.reply(200,u) if u else self.reply(401,{"error":"login required"})
        super().do_GET()
    def limited(self):
        now,ip=time.time(),(self.user() or {}).get("email") or self.headers.get("X-Forwarded-For",self.client_address[0]).split(",")[0]
        with LOCK:
            q=[t for t in HITS.get(ip,[]) if now-t<60]
            HITS[ip]=q+[now] if len(q)<20 else q
            return len(q)>=20
    def do_POST(self):
        if self.headers.get("Origin") not in ORIGINS:
            return self.reply(403,{"error":"forbidden"})
        if self.limited():
            return self.reply(429,{"error":"too many requests"})
        if self.path=="/api/logout":
            SESSIONS.pop(self.sid(),None)
            return self.reply(200,{"ok":True},("",0))
        if self.path not in ("/api/chat","/api/login"):
            return self.reply(404,{"error":"not found"})
        try:
            n=int(self.headers.get("Content-Length",0))
            if not 0<n<=16384: return self.reply(413,{"error":"bad size"})
            body=json.loads(self.rfile.read(n))
            key="credential" if self.path=="/api/login" else "message"
            val=body[key]
            if not isinstance(val,str) or not val.strip(): raise ValueError
        except Exception:
            return self.reply(400,{"error":"bad request"})
        if key=="credential": return self.login(val)
        if NEED and not self.user():
            return self.reply(401,{"error":"login required"})
        if len(val)>2000: return self.reply(413,{"error":"message too long"})
        try:
            data={"systemInstruction":{"parts":[{"text":PROMPT}]},"contents":[{"parts":[{"text":val}]}]}
            req=urllib.request.Request(URL,json.dumps(data).encode(),
                {"Content-Type":"application/json","x-goog-api-key":os.environ["GEMINI_API_KEY"]})
            res=json.load(urllib.request.urlopen(req,timeout=60))
            text="".join(p.get("text","") for p in res["candidates"][0]["content"]["parts"])
        except Exception as e:
            print("chat error:",type(e).__name__,getattr(e,"code",""))
            return self.reply(502,{"error":"AI unavailable"})
        self.reply(200,{"reply":text})
    def login(self,token):
        if not CID: return self.reply(503,{"error":"login not configured"})
        try:
            q=urllib.parse.urlencode({"id_token":token})
            t=json.load(urllib.request.urlopen("https://oauth2.googleapis.com/tokeninfo?"+q,timeout=15))
            assert t["aud"]==CID
            assert t["iss"] in ("accounts.google.com","https://accounts.google.com")
            assert int(t["exp"])>time.time() and str(t["email_verified"])=="true"
        except Exception:
            return self.reply(401,{"error":"login failed"})
        u={k:t.get(k,"") for k in ("name","email","picture")}
        s=secrets.token_urlsafe(32)
        SESSIONS[s]=(u,time.time()+28800)
        self.reply(200,u,(s,28800))

ThreadingHTTPServer(("0.0.0.0" if PUB else "127.0.0.1",int(os.environ.get("PORT",8000))),partial(H,directory=os.path.join(os.path.dirname(os.path.abspath(__file__)),"site"))).serve_forever()
