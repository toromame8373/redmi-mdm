#!/usr/bin/env python3
"""貸出管理サーバー（Python標準ライブラリのみ）"""
import json, os, time, secrets, hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
STATE_PATH = os.path.join(BASE, "state.json")

POLICY_DEFAULTS = {
    "blocked_packages": [],
    "install_restricted": False,
    "location_interval_sec": 300,
    "camera_disabled": False,
    "screen_capture_disabled": False,
    "status_bar_disabled": False,
    "keyguard_disabled": False,
    "location_disabled": False,
    "disallow_factory_reset": False,
    "disallow_safe_boot": False,
    "disallow_debugging": False,
    "disallow_unknown_sources": False,
    "disallow_vpn_config": False,
    "disallow_modify_accounts": False,
    "disallow_add_user": False,
    "disallow_bluetooth": False,
    "disallow_usb_file_transfer": False,
    "disallow_uninstall_apps": False,
    "max_time_to_lock_sec": 0,
    "always_on_vpn_package": "",
    "always_on_vpn_lockdown": False,
}
BOOL_KEYS = [k for k, v in POLICY_DEFAULTS.items() if isinstance(v, bool)]
COMMANDS = ("lock", "locate", "reboot", "wipe", "ring", "message")

def load_config():
    with open(CONFIG_PATH) as f:
        return json.load(f)

def load_state():
    state = {"policy": dict(POLICY_DEFAULTS), "commands": [],
             "last_report": None, "history": []}
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH) as f:
            saved = json.load(f)
        state.update(saved)
        policy = dict(POLICY_DEFAULTS)
        policy.update(saved.get("policy") or {})
        state["policy"] = policy
    return state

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

ADMIN_HTML = r"""<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>貸出管理</title>
<style>
body{font-family:sans-serif;max-width:760px;margin:0 auto;padding:12px;background:#f6f6f8;color:#111}
h1{font-size:22px}h2{font-size:17px;margin:4px 0 10px}
.card{background:#fff;border-radius:12px;padding:14px;margin:12px 0;box-shadow:0 1px 3px rgba(0,0,0,.12)}
button{padding:10px 14px;margin:4px 2px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:15px}
button.sub{background:#e5e7eb;color:#111}button.danger{background:#dc2626}
input[type=text],input[type=password],input[type=number],textarea{width:100%;box-sizing:border-box;padding:9px;border:1px solid #ccc;border-radius:8px;font-size:15px}
label{display:block;padding:7px 0;font-size:15px}
label input{transform:scale(1.25);margin-right:8px}
.row{display:flex;gap:8px;flex-wrap:wrap}.row>*{flex:1}
.kv{display:grid;grid-template-columns:130px 1fr;gap:4px 10px;font-size:14px}
.kv b{color:#555;font-weight:normal}
.applist{max-height:320px;overflow:auto;border:1px solid #ddd;border-radius:8px;padding:6px}
.applist label{padding:5px 2px;font-size:14px;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{padding:5px;border-bottom:1px solid #eee;text-align:left}
iframe{width:100%;height:280px;border:0;border-radius:8px}
.small{font-size:12px;color:#666}
</style>
<h1>貸出管理</h1>
<div class="card">
管理トークン<input id="tok" type="password">
<button onclick="save()">保存して読み込み</button>
<span id="msg" class="small"></span>
</div>

<div class="card"><h2>端末状態</h2><div id="status">読み込み中…</div>
<div id="map"></div></div>

<div class="card"><h2>操作（コマンド送信）</h2>
<div class="row">
<button onclick="cmd('locate')">今すぐ位置取得</button>
<button onclick="cmd('ring')">音を鳴らす</button>
</div><div class="row">
<button class="sub" onclick="if(confirm('遠隔ロックしますか？'))cmd('lock')">遠隔ロック</button>
<button class="sub" onclick="if(confirm('再起動しますか？'))cmd('reboot')">再起動</button>
</div>
メッセージ送信<input id="msgtext" type="text" placeholder="端末に全画面表示する文面">
<button onclick="sendMessage()">メッセージを送る</button>
<p class="small">指示は端末の次回ポーリング（最大約60秒）で実行されます。</p>
<button class="danger" onclick="wipe()">初期化（ワイプ）</button>
</div>

<div class="card"><h2>アプリ制限（ブロック画面対象）</h2>
<p class="small">チェックしたアプリは、起動するとブロック画面が出てホームへ戻されます。
自アプリ・設定・電話・ランチャーは自動で除外されます。</p>
<input id="appfilter" type="text" placeholder="アプリ名・パッケージ名で絞り込み" oninput="renderApps()">
<div class="applist" id="apps"></div>
<p class="small">一覧に無いものは1行1パッケージ名で追加:</p>
<textarea id="blocked_extra" rows="3"></textarea>
</div>

<div class="card"><h2>ポリシー</h2>
<label><input type="checkbox" id="install_restricted">アプリのインストール制限</label>
<label><input type="checkbox" id="camera_disabled">カメラ無効化</label>
<label><input type="checkbox" id="screen_capture_disabled">スクリーンショット／画面録画禁止</label>
<label><input type="checkbox" id="status_bar_disabled">ステータスバー無効化</label>
<label><input type="checkbox" id="keyguard_disabled">ロック画面無効化</label>
<label><input type="checkbox" id="location_disabled">位置情報そのものを無効化（位置取得も止まります）</label>
<label><input type="checkbox" id="disallow_factory_reset">工場出荷時リセット禁止</label>
<label><input type="checkbox" id="disallow_safe_boot">セーフモード禁止</label>
<label><input type="checkbox" id="disallow_debugging">USBデバッグ禁止</label>
<label><input type="checkbox" id="disallow_unknown_sources">提供元不明アプリのインストール禁止</label>
<label><input type="checkbox" id="disallow_vpn_config">VPN設定変更禁止</label>
<label><input type="checkbox" id="disallow_modify_accounts">アカウント追加・削除禁止</label>
<label><input type="checkbox" id="disallow_add_user">ユーザー追加禁止</label>
<label><input type="checkbox" id="disallow_bluetooth">Bluetooth無効化</label>
<label><input type="checkbox" id="disallow_usb_file_transfer">USBファイル転送禁止</label>
<label><input type="checkbox" id="disallow_uninstall_apps">アプリのアンインストール禁止</label>
位置送信間隔（秒、最小60）<input id="location_interval_sec" type="number" min="60">
自動ロックまでの時間（秒、0で無効）<input id="max_time_to_lock_sec" type="number" min="0">
常時接続VPNパッケージ名（空で解除。例 com.tailscale.ipn）<input id="always_on_vpn_package" type="text">
<label><input type="checkbox" id="always_on_vpn_lockdown">VPNが切れたら通信を遮断（ロックダウン）</label>
<p class="small">常時接続VPNは、インストール済みのパッケージ名でないと端末側で無視されます。
間違えると管理サーバーへ届かなくなる恐れがあるので注意。</p>
<button onclick="savePolicy()">ポリシーとアプリ制限を保存</button>
</div>

<div class="card"><h2>位置情報履歴</h2><div id="history">-</div></div>

<script>
const $=id=>document.getElementById(id);
const BOOLS=["install_restricted","camera_disabled","screen_capture_disabled",
"status_bar_disabled","keyguard_disabled","location_disabled",
"disallow_factory_reset","disallow_safe_boot","disallow_debugging",
"disallow_unknown_sources","disallow_vpn_config","disallow_modify_accounts",
"disallow_add_user","disallow_bluetooth","disallow_usb_file_transfer",
"disallow_uninstall_apps","always_on_vpn_lockdown"];
let allApps=[], blockedSet=new Set(), policyLoaded=false;
$('tok').value=localStorage.getItem('admin_token')||'';
function save(){localStorage.setItem('admin_token',$('tok').value);policyLoaded=false;refresh();}
function headers(){return{'Authorization':'Bearer '+$('tok').value,'Content-Type':'application/json'};}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
async function refresh(){
  const r=await fetch('/api/admin/status',{headers:headers()});
  if(!r.ok){$('status').textContent='認証エラー（管理トークンを確認）';return;}
  const s=await r.json(), rep=s.last_report||{};
  const ago=rep.received_at?Math.max(0,Math.round(Date.now()/1000-rep.received_at))+'秒前':'なし';
  let rows=[['最終接続',(rep.received_at?new Date(rep.received_at*1000).toLocaleString():'なし')+'（'+ago+'）'],
    ['機種',rep.model||'-'],['Android',(rep.android_version||'-')+' / パッチ '+(rep.security_patch||'-')],
    ['電池',(rep.battery??'-')+'%'+(rep.charging?'（充電中）':'')],
    ['デバイスオーナー',rep.device_owner?'有効':'無効'],
    ['管理アプリ版','versionCode '+(rep.app_version_code??'-')],
    ['ブロック画面サービス',rep.accessibility_running?'動作中':'停止中（suspendで代替中）'],
    ['ストレージ',rep.storage_free_gb!=null?('空き '+rep.storage_free_gb+'GB / '+rep.storage_total_gb+'GB'):'-'],
    ['ブロック中',(rep.blocked_packages||[]).join(', ')||'なし']];
  if(rep.lat!=null)rows.push(['位置',rep.lat+', '+rep.lon+'（精度'+Math.round(rep.accuracy||0)+'m） '+
    '<a target="_blank" href="https://www.openstreetmap.org/?mlat='+rep.lat+'&mlon='+rep.lon+'#map=16/'+rep.lat+'/'+rep.lon+'">地図で開く</a>']);
  $('status').innerHTML='<div class="kv">'+rows.map(r=>'<b>'+esc(r[0])+'</b><span>'+r[1]+'</span>').join('')+'</div>';
  if(rep.lat!=null){
    const d=0.01,bbox=[rep.lon-d,rep.lat-d,rep.lon+d,rep.lat+d].join(',');
    $('map').innerHTML='<iframe loading="lazy" src="https://www.openstreetmap.org/export/embed.html?bbox='+bbox+'&layer=mapnik&marker='+rep.lat+','+rep.lon+'"></iframe>';
  }
  const hist=(s.history||[]).slice().reverse();
  $('history').innerHTML=hist.length?'<table><tr><th>時刻</th><th>位置</th></tr>'+
    hist.map(h=>'<tr><td>'+new Date(h.t*1000).toLocaleString()+'</td><td>'+
    '<a target="_blank" href="https://www.openstreetmap.org/?mlat='+h.lat+'&mlon='+h.lon+'#map=16/'+h.lat+'/'+h.lon+'">'+
    h.lat.toFixed(5)+', '+h.lon.toFixed(5)+'</a></td></tr>').join('')+'</table>':'履歴なし';
  allApps=rep.apps||[];
  if(!policyLoaded){
    policyLoaded=true;
    for(const k of BOOLS)$(k).checked=!!s.policy[k];
    $('location_interval_sec').value=s.policy.location_interval_sec;
    $('max_time_to_lock_sec').value=s.policy.max_time_to_lock_sec||0;
    $('always_on_vpn_package').value=s.policy.always_on_vpn_package||'';
    blockedSet=new Set(s.policy.blocked_packages||[]);
    const known=new Set(allApps.map(a=>a.pkg));
    $('blocked_extra').value=[...blockedSet].filter(p=>!known.has(p)).join('\n');
  }
  renderApps();
}
function renderApps(){
  const q=($('appfilter').value||'').toLowerCase();
  document.querySelectorAll('#apps input[type=checkbox]').forEach(cb=>{
    if(cb.checked)blockedSet.add(cb.value);else blockedSet.delete(cb.value);});
  $('apps').innerHTML=allApps
    .filter(a=>!q||a.pkg.toLowerCase().includes(q)||(a.label||'').toLowerCase().includes(q))
    .map(a=>'<label><input type="checkbox" value="'+esc(a.pkg)+'"'+
      (blockedSet.has(a.pkg)?' checked':'')+'>'+esc(a.label)+' <span class="small">'+esc(a.pkg)+'</span></label>')
    .join('')||'<span class="small">アプリ一覧がまだ届いていません</span>';
}
async function cmd(c,text){
  await fetch('/api/admin/command',{method:'POST',headers:headers(),
    body:JSON.stringify({command:c,text:text||''})});
  $('msg').textContent='送信しました: '+c;
}
function sendMessage(){const t=$('msgtext').value.trim();if(t)cmd('message',t);}
function wipe(){
  if(!confirm('端末を初期化します。本当に実行しますか？'))return;
  if(prompt('確認のため WIPE と入力')!=='WIPE')return;
  cmd('wipe');
}
async function savePolicy(){
  renderApps();
  const extra=$('blocked_extra').value.split('\n').map(x=>x.trim()).filter(Boolean);
  const body={blocked_packages:[...new Set([...blockedSet,...extra])],
    location_interval_sec:parseInt($('location_interval_sec').value)||300,
    max_time_to_lock_sec:parseInt($('max_time_to_lock_sec').value)||0,
    always_on_vpn_package:$('always_on_vpn_package').value.trim()};
  for(const k of BOOLS)body[k]=$(k).checked;
  const r=await fetch('/api/admin/policy',{method:'POST',headers:headers(),body:JSON.stringify(body)});
  $('msg').textContent=r.ok?'保存しました（端末の次回ポーリングで反映）':'保存失敗';
  policyLoaded=false;refresh();
}
refresh();setInterval(refresh,30000);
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
                            "last_report": STATE["last_report"],
                            "history": STATE.get("history") or []})
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/device/report":
            if not token_ok(self.headers.get("Authorization"), CONFIG["device_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            rep = self.read_json()
            rep["received_at"] = int(time.time())
            prev = STATE.get("last_report") or {}
            if "lat" not in rep and "lat" in prev:
                for k in ("lat", "lon", "accuracy", "loc_time"):
                    rep[k] = prev.get(k)
            STATE["last_report"] = rep
            if "lat" in rep and rep.get("loc_time") != prev.get("loc_time"):
                STATE["history"] = (STATE.get("history") or [])[-499:] + [
                    {"t": rep["received_at"], "lat": rep["lat"], "lon": rep["lon"]}]
            save_state(STATE)
            self.send_json({"ok": True})
        elif path == "/api/admin/command":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            body = self.read_json()
            cmd = body.get("command")
            if cmd not in COMMANDS:
                return self.send_json({"error": "bad command"}, 400)
            STATE["commands"].append(
                {"command": cmd, "text": str(body.get("text") or "")[:500]})
            save_state(STATE)
            self.send_json({"ok": True})
        elif path == "/api/admin/policy":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            body = self.read_json()
            policy = dict(POLICY_DEFAULTS)
            policy["blocked_packages"] = [
                str(x) for x in body.get("blocked_packages", [])]
            for k in BOOL_KEYS:
                policy[k] = bool(body.get(k, False))
            policy["location_interval_sec"] = max(
                60, int(body.get("location_interval_sec", 300)))
            policy["max_time_to_lock_sec"] = max(
                0, int(body.get("max_time_to_lock_sec", 0)))
            policy["always_on_vpn_package"] = str(
                body.get("always_on_vpn_package") or "").strip()
            STATE["policy"] = policy
            save_state(STATE)
            self.send_json({"ok": True})
        else:
            self.send_json({"error": "not found"}, 404)

if __name__ == "__main__":
    port = int(CONFIG.get("port", 8765))
    host = CONFIG.get("host", "0.0.0.0")
    print(f"listening on {host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
