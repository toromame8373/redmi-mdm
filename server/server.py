#!/usr/bin/env python3
"""貸出管理サーバー（Python標準ライブラリのみ）"""
import json, os, time, secrets, hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
STATE_PATH = os.path.join(BASE, "state.json")

def load_config():
    with open(CONFIG_PATH) as f:
        return json.load(f)

def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH) as f:
            return json.load(f)
    return {"policy": {"blocked_packages": [], "install_restricted": False,
                       "location_interval_sec": 300},
            "commands": [], "last_report": None, "history": []}

def save_state(s):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)

STATE = load_state()
CONFIG = load_config()

def token_ok(header, expected):
    if not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:], expected)

ADMIN_HTML = """<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>貸出管理</title>
<style>body{font-family:sans-serif;max-width:720px;margin:20px auto;padding:0 16px}
button{padding:8px 16px;margin:4px}textarea{width:100%}pre{background:#f4f4f4;padding:12px;overflow:auto}</style>
<h1>貸出管理</h1>
<p>管理トークン: <input id="tok" type="password" size="40">
<button onclick="save()">保存</button></p>
<div id="status">読み込み中…</div>
<h2>操作</h2>
<button onclick="cmd('lock')">遠隔ロック</button>
<button onclick="cmd('locate')">今すぐ位置取得</button>
<h2>ポリシー</h2>
<label><input type="checkbox" id="install"> アプリのインストール制限</label><br>
位置送信間隔（秒）: <input id="interval" type="number" min="60" value="300"><br>
ブロックするアプリ（1行1パッケージ名）:<br>
<textarea id="blocked" rows="8"></textarea><br>
<button onclick="savePolicy()">ポリシー保存</button>
<h2>インストール済みアプリ</h2><pre id="apps"></pre>
<script>
const $=id=>document.getElementById(id);
$('tok').value=localStorage.getItem('admin_token')||'';
function save(){localStorage.setItem('admin_token',$('tok').value);refresh();}
function headers(){return{'Authorization':'Bearer '+$('tok').value,'Content-Type':'application/json'};}
async function refresh(){
  const r=await fetch('/api/admin/status',{headers:headers()});
  if(!r.ok){$('status').textContent='認証エラー';return;}
  const s=await r.json(); const rep=s.last_report||{};
  let html='最終受信: '+(rep.received_at?new Date(rep.received_at*1000).toLocaleString():'なし')
    +'<br>機種: '+(rep.model||'-')+' / 電池: '+(rep.battery??'-')+'%'
    +'<br>デバイスオーナー: '+(rep.device_owner?'有効':'無効');
  if(rep.lat!=null){html+='<br>位置: '+rep.lat+', '+rep.lon+'（精度'+Math.round(rep.accuracy||0)+'m） '
    +'<a target="_blank" href="https://www.openstreetmap.org/?mlat='+rep.lat+'&mlon='+rep.lon+'#map=16/'+rep.lat+'/'+rep.lon+'">地図で開く</a>';}
  $('status').innerHTML=html;
  $('install').checked=!!s.policy.install_restricted;
  $('interval').value=s.policy.location_interval_sec;
  $('blocked').value=(s.policy.blocked_packages||[]).join('\\n');
  $('apps').textContent=(rep.apps||[]).map(a=>a.pkg+'  ('+a.label+')').join('\\n');
}
async function cmd(c){await fetch('/api/admin/command',{method:'POST',headers:headers(),body:JSON.stringify({command:c})});alert('送信しました（端末の次回ポーリングで実行）');}
async function savePolicy(){
  const body={install_restricted:$('install').checked,
    location_interval_sec:parseInt($('interval').value)||300,
    blocked_packages:$('blocked').value.split('\\n').map(x=>x.trim()).filter(Boolean)};
  await fetch('/api/admin/policy',{method:'POST',headers:headers(),body:JSON.stringify(body)});
  alert('保存しました');
}
refresh(); setInterval(refresh,30000);
</script></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n == 0:
            return {}
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = ADMIN_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/device/poll":
            if not token_ok(self.headers.get("Authorization"), CONFIG["device_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            cmds = STATE["commands"]
            STATE["commands"] = []
            save_state(STATE)
            self.send_json({"policy": STATE["policy"], "commands": cmds})
        elif path == "/api/admin/status":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            self.send_json({"policy": STATE["policy"],
                            "last_report": STATE["last_report"]})
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/device/report":
            if not token_ok(self.headers.get("Authorization"), CONFIG["device_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            rep = self.read_json()
            rep["received_at"] = int(time.time())
            # 位置が無い報告では前回位置を引き継ぐ
            prev = STATE.get("last_report") or {}
            if "lat" not in rep and "lat" in prev:
                for k in ("lat", "lon", "accuracy", "loc_time"):
                    rep[k] = prev.get(k)
            STATE["last_report"] = rep
            if "lat" in rep:
                STATE["history"] = (STATE.get("history") or [])[-199:] + [
                    {"t": rep["received_at"], "lat": rep["lat"], "lon": rep["lon"]}]
            save_state(STATE)
            self.send_json({"ok": True})
        elif path == "/api/admin/command":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            cmd = self.read_json().get("command")
            if cmd not in ("lock", "locate"):
                return self.send_json({"error": "bad command"}, 400)
            STATE["commands"].append(cmd)
            save_state(STATE)
            self.send_json({"ok": True})
        elif path == "/api/admin/policy":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            body = self.read_json()
            STATE["policy"] = {
                "blocked_packages": [str(x) for x in body.get("blocked_packages", [])],
                "install_restricted": bool(body.get("install_restricted", False)),
                "location_interval_sec": max(60, int(body.get("location_interval_sec", 300))),
            }
            save_state(STATE)
            self.send_json({"ok": True})
        else:
            self.send_json({"error": "not found"}, 404)

if __name__ == "__main__":
    port = int(CONFIG.get("port", 8765))
    host = CONFIG.get("host", "0.0.0.0")
    print(f"listening on {host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
