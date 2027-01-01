#!/usr/bin/env python3
"""貸出管理サーバー（Python標準ライブラリのみ）"""
import json, os, time, secrets, hmac, struct, zlib, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
STATE_PATH = os.path.join(BASE, "state.json")

POLICY_DEFAULTS = {
    "blocked_packages": [],
    # 削除禁止アプリ（アンインストール不可）。既定でLINEを入れておく
    "uninstall_blocked_packages": ["jp.naver.line.android"],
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
    "settings_totp_protected": False,
    "settings_guard": True,
    # 設定アプリ許可リスト方式（v0.5.7以降）: 認証なしで使えるカテゴリ
    "settings_allowlist": ["wifi", "bluetooth", "sound", "display",
                           "wallpaper", "notification", "battery",
                           "datetime", "language", "apps_view",
                           "app_info", "connected"],
    "settings_allow_patterns": [],
    "settings_deny_patterns": [],
    "admin_password_salt": "",
    "admin_password_hash": "",
}
BOOL_KEYS = [k for k, v in POLICY_DEFAULTS.items() if isinstance(v, bool)]
COMMANDS = ("lock", "locate", "reboot", "wipe", "ring", "message", "totp_reset",
            "update_check", "install_package", "uninstall_package",
            "full_unlock", "full_unlock_end", "admin_unlock_remote",
            "remote_tap", "remote_swipe", "remote_key", "remote_text",
            "remote_launch", "remote_screenshot")

def load_config():
    with open(CONFIG_PATH) as f:
        return json.load(f)

def load_state():
    state = {"policy": dict(POLICY_DEFAULTS), "commands": [],
             "last_report": None, "history": [], "last_poll_at": None}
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

ADMIN_HTML = r"""<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>貸出管理</title>
<link rel="manifest" href="/manifest.json">
<meta name="theme-color" content="#0b1220">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="貸出管理">
<link rel="apple-touch-icon" href="/icon-192.png">
<link rel="icon" type="image/png" href="/icon-192.png">
<style>
:root{
  --bg:#0b1220;--bg2:#0e1628;--card:#131e33;--card2:#182642;
  --line:#24365a;--text:#e8eef9;--muted:#93a5c4;--accent:#3b82f6;
  --accent2:#22c55e;--danger:#ef4444;--warn:#f59e0b;--radius:18px;
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;font-family:-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;
  background:linear-gradient(180deg,#0d1730 0,var(--bg) 240px);color:var(--text);
  padding-bottom:calc(28px + env(safe-area-inset-bottom))}
.wrap{max-width:720px;margin:0 auto;padding:0 14px}
header{position:sticky;top:0;z-index:10;backdrop-filter:blur(14px);
  background:rgba(11,18,32,.78);border-bottom:1px solid rgba(36,54,90,.6);
  padding:calc(10px + env(safe-area-inset-top)) 0 10px}
header .wrap{display:flex;align-items:center;gap:12px}
header img{width:40px;height:40px;border-radius:11px}
header h1{font-size:19px;margin:0;letter-spacing:.02em}
header .sub{font-size:12px;color:var(--muted)}
.badge{margin-left:auto;padding:6px 12px;border-radius:999px;font-size:12px;font-weight:700;
  background:#1e293b;color:var(--muted);border:1px solid var(--line);white-space:nowrap}
.badge.on{background:rgba(34,197,94,.15);color:#4ade80;border-color:rgba(34,197,94,.45)}
.badge.off{background:rgba(239,68,68,.12);color:#f87171;border-color:rgba(239,68,68,.4)}
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:var(--radius);padding:16px;margin:14px 0;box-shadow:0 8px 24px rgba(0,0,0,.35)}
.card h2{font-size:15px;margin:0 0 12px;display:flex;align-items:center;gap:8px}
.card h2::before{content:"";width:4px;height:16px;border-radius:2px;background:var(--accent)}
.hero{display:flex;align-items:center;gap:16px}
.hero .model{font-size:20px;font-weight:800}
.hero .meta{font-size:13px;color:var(--muted);margin-top:2px}
.batt{margin-left:auto;text-align:right;min-width:104px}
.batt .pct{font-size:26px;font-weight:800;line-height:1}
.batt .lbl{font-size:11px;color:var(--muted);margin-top:3px}
.gauge{height:8px;border-radius:99px;background:#0a1120;border:1px solid var(--line);
  overflow:hidden;margin-top:8px}
.gauge i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#22c55e,#4ade80);
  transition:width .6s}
.gauge i.low{background:linear-gradient(90deg,#ef4444,#f87171)}
.gauge i.mid{background:linear-gradient(90deg,#f59e0b,#fbbf24)}
.kv{display:grid;grid-template-columns:118px 1fr;gap:9px 12px;font-size:14px;margin-top:14px}
.kv b{color:var(--muted);font-weight:500}
.kv span{word-break:break-all}
.kv a{color:#60a5fa}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700}
.pill.ok{background:rgba(34,197,94,.15);color:#4ade80}
.pill.ng{background:rgba(245,158,11,.15);color:#fbbf24}
iframe{width:100%;height:260px;border:0;border-radius:14px;margin-top:14px}
.btns{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button{appearance:none;border:0;border-radius:14px;padding:14px 10px;font-size:15px;font-weight:700;
  background:linear-gradient(180deg,#4a90f7,#2563eb);color:#fff;cursor:pointer;
  box-shadow:0 4px 14px rgba(37,99,235,.35)}
button:active{transform:scale(.98)}
button.sub{background:#1c2c4d;color:var(--text);box-shadow:none;border:1px solid var(--line)}
button.danger{background:linear-gradient(180deg,#f05252,#dc2626);box-shadow:0 4px 14px rgba(220,38,38,.3);width:100%}
button.wide{width:100%}
input[type=text],input[type=password],input[type=number],textarea{
  width:100%;padding:12px;border:1px solid var(--line);border-radius:12px;
  background:#0a1120;color:var(--text);font-size:15px;margin:6px 0}
input:focus,textarea:focus{outline:2px solid var(--accent);border-color:transparent}
.flabel{font-size:13px;color:var(--muted);margin-top:12px;display:block}
.small{font-size:12px;color:var(--muted);line-height:1.6}
.switch-row{display:flex;align-items:center;gap:12px;padding:11px 2px;
  border-bottom:1px solid rgba(36,54,90,.55);font-size:15px;cursor:pointer}
.switch-row:last-of-type{border-bottom:0}
.switch-row .txt{flex:1}
.switch{position:relative;width:50px;height:30px;flex:none}
.switch input{position:absolute;opacity:0;width:100%;height:100%;margin:0;cursor:pointer;z-index:2}
.switch i{position:absolute;inset:0;border-radius:999px;background:#26365a;transition:.2s}
.switch i::after{content:"";position:absolute;top:3px;left:3px;width:24px;height:24px;
  border-radius:50%;background:#cbd5e1;transition:.2s}
.switch input:checked + i{background:var(--accent)}
.switch input:checked + i::after{transform:translateX(20px);background:#fff}
.applist{max-height:340px;overflow:auto;border:1px solid var(--line);border-radius:14px;
  background:#0a1120;margin-top:8px}
.applist label{display:flex;align-items:center;gap:11px;padding:11px 12px;cursor:pointer;
  border-bottom:1px solid rgba(36,54,90,.45);font-size:14px}
.applist label:last-child{border-bottom:0}
.applist input{width:21px;height:21px;accent-color:var(--danger);flex:none}
.applist .pkg{display:block;font-size:11px;color:var(--muted);word-break:break-all}
.applist label:has(input:checked){background:rgba(239,68,68,.1)}
.count{font-size:12px;color:var(--muted);margin-top:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{padding:8px 4px;border-bottom:1px solid rgba(36,54,90,.55);text-align:left}
th{color:var(--muted);font-weight:500}
td a{color:#60a5fa;text-decoration:none}
#toast{position:fixed;left:50%;bottom:calc(22px + env(safe-area-inset-bottom));
  transform:translate(-50%,80px);background:#1e3a5f;color:#fff;padding:12px 20px;
  border-radius:999px;font-size:14px;font-weight:700;box-shadow:0 10px 30px rgba(0,0,0,.5);
  transition:transform .3s;z-index:50;max-width:92vw;text-align:center}
#toast.show{transform:translate(-50%,0)}
details summary{cursor:pointer;font-size:14px;color:var(--muted);padding:6px 0}
/* ---- セクション見出し・要約チップ ---- */
.sect{display:flex;align-items:center;gap:10px;margin:26px 2px 2px}
.sect .ic{font-size:20px;width:38px;height:38px;display:flex;align-items:center;justify-content:center;
  background:#16263f;border:1px solid var(--line);border-radius:12px;flex:none}
.sect h2{font-size:17px;margin:0}
.sect .desc{font-size:12px;color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chip{padding:7px 12px;border-radius:999px;font-size:13px;font-weight:700;
  background:#0a1120;border:1px solid var(--line);color:var(--muted)}
.chip b{color:var(--text)}
.chip.ok{border-color:rgba(34,197,94,.5);color:#4ade80}
.chip.warn{border-color:rgba(245,158,11,.55);color:#fbbf24}
.chip.ng{border-color:rgba(239,68,68,.55);color:#f87171}
/* ---- 接続診断 ---- */
.diag{display:flex;gap:12px;padding:12px 2px;border-bottom:1px solid rgba(36,54,90,.55)}
.diag:last-child{border-bottom:0}
.diag .dot{width:14px;height:14px;border-radius:50%;flex:none;margin-top:4px;background:#64748b}
.diag.ok .dot{background:#22c55e;box-shadow:0 0 10px rgba(34,197,94,.7)}
.diag.warn .dot{background:#f59e0b;box-shadow:0 0 10px rgba(245,158,11,.7)}
.diag.ng .dot{background:#ef4444;box-shadow:0 0 10px rgba(239,68,68,.7)}
.diag .t{font-weight:700;font-size:15px}
.diag .v{font-size:13px;color:var(--muted);margin-top:1px;word-break:break-all}
.diag .hint{font-size:13px;color:#fbbf24;margin-top:5px;line-height:1.55}
.diag.ng .hint{color:#fca5a5}
/* ---- 確認モーダル ---- */
#modalback{position:fixed;inset:0;background:rgba(2,6,16,.72);backdrop-filter:blur(4px);
  z-index:100;display:none;align-items:flex-end;justify-content:center}
#modalback.show{display:flex}
#modal{width:100%;max-width:520px;background:linear-gradient(180deg,#1a2a47,#121f38);
  border:1px solid var(--line);border-bottom:0;border-radius:24px 24px 0 0;
  padding:24px 20px calc(20px + env(safe-area-inset-bottom));text-align:center;
  animation:slideup .22s ease-out}
@keyframes slideup{from{transform:translateY(40px);opacity:.4}to{transform:none;opacity:1}}
#modal .mic{font-size:44px;line-height:1.1}
#modal h3{font-size:20px;margin:10px 0 6px}
#modal .mdesc{font-size:14px;color:var(--muted);line-height:1.65;white-space:pre-line}
#modal .mtarget{margin:14px 0 2px;padding:11px;border-radius:12px;background:#0a1120;
  border:1px solid var(--line);font-size:14px;word-break:break-all}
#modal.danger{border-color:rgba(239,68,68,.6)}
#modal.danger h3{color:#f87171}
#modal.warnlvl{border-color:rgba(245,158,11,.6)}
#modal.warnlvl h3{color:#fbbf24}
#modal input{margin-top:14px;text-align:center;font-size:17px;letter-spacing:.2em}
.mbtns{display:grid;grid-template-columns:1fr 1.4fr;gap:12px;margin-top:20px}
.mbtns button{padding:17px 8px;font-size:16px;border-radius:16px}
.mbtns .cancel{background:#26365a;color:var(--text);box-shadow:none}
#modal.danger .ok{background:linear-gradient(180deg,#f05252,#dc2626);
  box-shadow:0 4px 16px rgba(220,38,38,.45)}
#modal.warnlvl .ok{background:linear-gradient(180deg,#f5a623,#d97706);
  box-shadow:0 4px 16px rgba(217,119,6,.4)}
@media(min-width:560px){#modalback{align-items:center;padding:20px}
  #modal{border-radius:24px;border-bottom:1px solid var(--line)}}

</style>
</head>
<body>
<header><div class="wrap">
  <img src="/icon-192.png" alt="">
  <div><h1>貸出管理</h1><div class="sub">Redmi 12 5G リモート管理</div></div>
  <span class="badge" id="connbadge">接続確認中</span>
</div></header>
<div class="wrap">

<div class="sect"><div class="ic">🔐</div><div><h2>認証</h2>
  <div class="desc">管理トークンでこの画面を有効化</div></div></div>
<div class="card">
  <input id="tok" type="password" placeholder="管理トークン" autocomplete="current-password">
  <button class="wide" onclick="askSaveToken()">保存して読み込み</button>
  <p class="small">トークンはこの端末のブラウザ内にだけ保存されます。ホーム画面に追加するとアプリのように開けます。</p>
</div>

<div class="sect"><div class="ic">📱</div><div><h2>端末状態</h2>
  <div class="desc">接続・電池・位置の現在値</div></div></div>
<div class="card">
  <div id="hero"></div>
  <div class="chips" id="chips"></div>
  <div id="status">読み込み中…</div>
  <div id="map"></div>
</div>

<div class="sect"><div class="ic">🩺</div><div><h2>接続診断</h2>
  <div class="desc">繋がらない原因を項目ごとに表示</div></div></div>
<div class="card"><div id="diag">診断中…</div></div>

<div class="sect"><div class="ic">🎛️</div><div><h2>操作（コマンド送信）</h2>
  <div class="desc">実行前に必ず確認画面が出ます</div></div></div>
<div class="card">
  <div class="btns">
    <button onclick="askCmd('locate')">📍 今すぐ位置取得</button>
    <button onclick="askCmd('ring')">🔔 音を鳴らす</button>
    <button class="sub" onclick="askCmd('lock')">🔒 遠隔ロック</button>
    <button class="sub" onclick="askCmd('reboot')">🔄 再起動</button>
    <button class="sub" onclick="askCmd('update_check')">⬆️ アップデートを確認させる</button>
  </div>
  <label class="flabel">メッセージ送信（端末に全画面表示）</label>
  <input id="msgtext" type="text" placeholder="表示する文面">
  <button class="wide" onclick="askMessage()">メッセージを送る</button>
  <p class="small">指示は端末の次回ポーリング（最大約60秒）で実行されます。</p>
  <button class="sub wide" onclick="askCmd('totp_reset')">🔑 設定画面のTOTPロックをリセット</button>
  <p class="small">認証アプリを失くしたとき用。次に端末で貸出管理アプリを開くと
  TOTPの再登録画面になります（それまでは設定画面に入れません）。</p>
  <button class="sub wide" onclick="askCmd('admin_unlock_remote')">🔓 管理者ロックを遠隔解除</button>
  <p class="small">端末側の認証（6桁コード／パスワード）を省略して、管理者画面を
  認証済み状態で開かせます。実行すると端末に通知が出て、借りる人画面にも
  遠隔解除された旨が表示されます。解除後の自動ロック（無操作・
  バックグラウンド）は通常どおり効きます。</p>
  <label class="flabel">制限の一時解除（緊急用。ネットワーク不具合等で端末が使えないとき）</label>
  <div class="btns">
    <button class="sub" onclick="askFullUnlock(30)">🆓 30分解除</button>
    <button class="sub" onclick="askFullUnlock(60)">🆓 1時間解除</button>
    <button class="sub" onclick="askFullUnlock(180)">🆓 3時間解除</button>
    <button class="sub" onclick="askCmd('full_unlock_end')">🔒 今すぐ制限を戻す</button>
  </div>
  <p class="small">選んだ時間だけ全ての制限（アプリブロック・各種禁止・常時VPN・
  設定アプリ保護）を外します。デバイスオーナーと管理アプリの削除禁止は維持され、
  時間が過ぎると端末側で自動的に制限へ戻ります。端末側でも、貸出管理アプリの
  管理者画面（TOTP解除後）から同じ操作ができます（ネットワーク不通時用）。
  現在の解除状態は端末状態・接続診断に表示されます。</p>
  <button class="danger" onclick="askCmd('wipe')">⚠️ 初期化（ワイプ）</button>
</div>

<div class="sect"><div class="ic">🔑</div><div><h2>管理パスワード</h2>
  <div class="desc">端末の認証画面で「パスワード」を選んで入れるパスワード</div></div></div>
<div class="card">
  <div id="pwstate" class="small">読み込み中…</div>
  <label class="flabel">新しいパスワード（4文字以上）</label>
  <input id="adminpw" type="password" autocomplete="new-password">
  <div class="btns">
    <button onclick="askSetPassword()">パスワードを設定・変更</button>
    <button class="sub" onclick="askDisablePassword()">パスワードを無効化</button>
  </div>
  <p class="small">端末へはハッシュのみがポリシー経由で渡り、平文は保存されません。
  次回ポーリング（最大約60秒）で端末に反映されます。</p>
</div>

<div class="sect"><div class="ic">🖱️</div><div><h2>遠隔操作</h2>
  <div class="desc">画面を見ながらタップ・キー・文字入力（操作は端末に通知されます）</div></div></div>
<div class="card">
  <div class="btns">
    <button onclick="cmd('remote_screenshot')">📷 スクリーンショット取得</button>
    <button class="sub" onclick="loadScreenshot()">🔄 画像を再読み込み</button>
  </div>
  <p class="small">取得指示の後、数秒待って「画像を再読み込み」を押してください。
  画像をクリックすると、その位置へタップを送信します（送信は次回ポーリング時、最大約60秒）。</p>
  <div id="shotwrap" style="text-align:center"></div>
  <div id="shotmeta" class="small"></div>
  <div class="btns">
    <button class="sub" onclick="cmd('remote_key','back')">⬅️ 戻る</button>
    <button class="sub" onclick="cmd('remote_key','home')">🏠 ホーム</button>
    <button class="sub" onclick="cmd('remote_key','recents')">🗂️ 最近のアプリ</button>
    <button class="sub" onclick="cmd('remote_key','power')">⏻ 電源メニュー</button>
  </div>
  <label class="flabel">文字入力（フォーカス中の入力欄へ）</label>
  <input id="remotetext" type="text">
  <button class="wide" onclick="sendRemoteText()">文字を送信</button>
  <label class="flabel">アプリ起動（パッケージ名）</label>
  <input id="remotepkg" type="text" placeholder="com.example.app">
  <button class="wide" onclick="sendRemoteLaunch()">アプリを起動</button>
  <label class="flabel">スワイプ（x1,y1,x2,y2 を0〜1000で）</label>
  <input id="remoteswipe" type="text" placeholder="500,800,500,300">
  <button class="wide" onclick="sendRemoteSwipe()">スワイプ送信</button>
</div>

<div class="sect"><div class="ic">📦</div><div><h2>アプリ強制インストール</h2>
  <div class="desc">パッケージ名指定でAurora経由（匿名）取得し無言インストール</div></div></div>
<div class="card">
  <label class="flabel">パッケージ名（例 com.aurora.store）</label>
  <input id="pkgname" type="text" placeholder="com.example.app" autocomplete="off">
  <div class="btns">
    <button onclick="askInstall()">⬇️ 強制インストール</button>
    <button class="sub" onclick="askUninstall()">🗑️ アンインストール</button>
  </div>
  <p class="small">Google Playの無料アプリのみ取得できます（有料アプリ不可）。
  Aurora Storeの匿名認証＋非公式APIを使うため、将来壊れる可能性があります。
  取得・インストールには数分かかる場合があり、結果は端末状態と接続診断に表示されます。
  管理アプリ自身のアンインストールは端末側で拒否されます。</p>
  <div id="installresult"></div>
</div>

<div class="sect"><div class="ic">🚫</div><div><h2>アプリ制限</h2>
  <div class="desc">起動するとブロック画面が出るアプリ</div></div></div>
<div class="card">
  <p class="small">チェックしたアプリは、起動するとブロック画面が出てホームへ戻されます。
  自アプリ・設定・電話・ランチャーは自動で除外されます。</p>
  <input id="appfilter" type="text" placeholder="🔎 アプリ名・パッケージ名で絞り込み" oninput="renderApps()">
  <div class="applist" id="apps"></div>
  <div class="count" id="appcount"></div>
  <label class="flabel">一覧に無いものは1行1パッケージ名で追加</label>
  <textarea id="blocked_extra" rows="3"></textarea>
</div>

<div class="sect"><div class="ic">⚙️</div><div><h2>ポリシー</h2>
  <div class="desc">制限・禁止項目と各種設定</div></div></div>
<div class="card">
  <div id="policies"></div>
  <label class="flabel">位置送信間隔（秒、最小60）</label>
  <input id="location_interval_sec" type="number" min="60">
  <label class="flabel">自動ロックまでの時間（秒、0で無効）</label>
  <input id="max_time_to_lock_sec" type="number" min="0">
  <label class="flabel">削除禁止アプリ（1行1パッケージ名。アンインストールできなくなります）</label>
  <textarea id="uninstall_blocked_packages" rows="3"
    placeholder="jp.naver.line.android"></textarea>
  <p class="small">ここに入れたアプリは端末で削除できなくなります（LINE等、連絡手段を
  消されないため）。未インストールでも指定でき、導入後に自動で効きます。
  削除したいときは先にここから外して保存してください。
  一時完全制限解除中は外れます。</p>
  <label class="flabel">設定アプリで認証なしに使える画面（許可リスト方式）</label>
  <div id="settings_allowlist"></div>
  <p class="small">チェックした画面は借りる人がそのまま使えます（Wi-Fi・Bluetooth・
  音量・画面・壁紙・通知等）。ユーザー補助・デバイス管理・開発者向け・
  セキュリティ・アカウント・リセット等の危険画面と、判定できない画面は
  認証（6桁コード／管理パスワード）で守られ、認証後は10分間使えます。
  上の「設定アプリ保護（許可リスト方式）」がONのときに効きます。</p>
  <label class="flabel">追加で許可する画面パターン（1行1件、クラス名・タイトルの部分一致）</label>
  <textarea id="settings_allow_patterns" rows="2"></textarea>
  <label class="flabel">追加で禁止する画面パターン（1行1件、許可より優先）</label>
  <textarea id="settings_deny_patterns" rows="2"></textarea>
  <label class="flabel">常時接続VPNパッケージ名（空で解除。例 com.tailscale.ipn）</label>
  <input id="always_on_vpn_package" type="text">
  <p class="small">常時接続VPNは、インストール済みのパッケージ名でないと端末側で無視されます。
  間違えると管理サーバーへ届かなくなる恐れがあるので注意。</p>
  <button class="wide" onclick="askSavePolicy()">ポリシーとアプリ制限を保存</button>
</div>

<div class="sect"><div class="ic">🗺️</div><div><h2>位置情報履歴</h2>
  <div class="desc">新しい順に最大500件</div></div></div>
<div class="card"><div id="history">-</div></div>

</div>
<div id="toast"></div>
<div id="modalback"><div id="modal" role="alertdialog" aria-modal="true">
  <div class="mic" id="mic"></div>
  <h3 id="mtitle"></h3>
  <div class="mdesc" id="mdesc"></div>
  <div class="mtarget" id="mtarget" style="display:none"></div>
  <input id="minput" type="text" style="display:none" autocomplete="off">
  <div class="mbtns">
    <button class="cancel" id="mcancel">キャンセル</button>
    <button class="ok" id="mok">実行する</button>
  </div>
</div></div>
<script>
const $=id=>document.getElementById(id);
const POLICY_LABELS=[
["install_restricted","アプリのインストール制限"],
["camera_disabled","カメラ無効化"],
["screen_capture_disabled","スクリーンショット／画面録画禁止"],
["status_bar_disabled","ステータスバー無効化"],
["keyguard_disabled","ロック画面無効化"],
["location_disabled","位置情報そのものを無効化（位置取得も止まります）"],
["disallow_factory_reset","工場出荷時リセット禁止"],
["disallow_safe_boot","セーフモード禁止"],
["disallow_debugging","USBデバッグ禁止"],
["disallow_unknown_sources","提供元不明アプリのインストール禁止"],
["disallow_vpn_config","VPN設定変更禁止"],
["disallow_modify_accounts","アカウント追加・削除禁止"],
["disallow_add_user","ユーザー追加禁止"],
["disallow_bluetooth","Bluetooth無効化"],
["disallow_usb_file_transfer","USBファイル転送禁止"],
["disallow_uninstall_apps","アプリのアンインストール禁止"],
["always_on_vpn_lockdown","VPNが切れたら通信を遮断（ロックダウン）"],
["settings_totp_protected","Android設定アプリ全体を認証保護（旧方式。開くときに認証、10分一時解除）"],
["settings_guard","設定アプリ保護・許可リスト方式（Wi-Fi等の通常画面はそのまま、危険画面だけ認証。既定ON、認証未設定時は効きません）"]];
const BOOLS=POLICY_LABELS.map(p=>p[0]);
$('policies').innerHTML=POLICY_LABELS.map(([k,label])=>
  '<label class="switch-row"><span class="txt">'+label+'</span>'+
  '<span class="switch"><input type="checkbox" id="'+k+'"><i></i></span></label>').join('');
const SETTINGS_CATS=[["wifi","Wi-Fi・テザリング"],["bluetooth","Bluetooth"],
["sound","音量・サウンド"],["display","画面・明るさ"],["wallpaper","壁紙・テーマ"],
["notification","通知"],["battery","バッテリー"],["storage","ストレージ"],
["datetime","日付と時刻"],["language","言語・キーボード"],
["apps_view","アプリ一覧"],["app_info","アプリ情報（通常表示）"],
["connected","接続済みデバイス・印刷・NFC"],["home","ホームアプリ・デフォルトアプリ"]];
$('settings_allowlist').innerHTML=SETTINGS_CATS.map(([k,label])=>
  '<label class="switch-row"><span class="txt">'+label+'</span>'+
  '<span class="switch"><input type="checkbox" id="allow_'+k+'"><i></i></span></label>').join('');
let allApps=[], blockedSet=new Set(), policyLoaded=false, toastTimer=null;
$('tok').value=localStorage.getItem('admin_token')||'';
function toast(t){const el=$('toast');el.textContent=t;el.classList.add('show');
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.remove('show'),2600);}
function save(){localStorage.setItem('admin_token',$('tok').value);policyLoaded=false;refresh();}
function headers(){return{'Authorization':'Bearer '+$('tok').value,'Content-Type':'application/json'};}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function agoText(sec){
  if(sec<60)return sec+'秒前';
  if(sec<3600)return Math.floor(sec/60)+'分前';
  if(sec<86400)return Math.floor(sec/3600)+'時間前';
  return Math.floor(sec/86400)+'日前';}

// ---- 接続診断 ----
let diagFetch={state:'unknown',at:null}; // ok / auth / down
function diagRow(level,title,value,hint){
  return '<div class="diag '+level+'"><div class="dot"></div><div>'+
    '<div class="t">'+esc(title)+'</div><div class="v">'+value+'</div>'+
    (hint?'<div class="hint">'+esc(hint)+'</div>':'')+'</div></div>';
}
function renderDiag(s){
  const rep=(s&&s.last_report)||{};
  const now=Date.now()/1000;
  const rows=[];
  if(diagFetch.state==='down'){
    rows.push(diagRow('ng','管理サーバー到達','接続できません',
      '対処: この端末がTailscaleに接続しているか、サーバー（OCI）が起動しているか確認してください。'));
    rows.push(diagRow('warn','admin_token認証','未確認（サーバー不通のため）',''));
  }else if(diagFetch.state==='auth'){
    rows.push(diagRow('ok','管理サーバー到達','応答あり',''));
    rows.push(diagRow('ng','admin_token認証','認証失敗（401）',
      '対処: 管理トークンが正しいか確認してください。OCIの ~/redmi-mdm/config.json の admin_token です。'));
  }else{
    rows.push(diagRow('ok','管理サーバー到達','応答あり',''));
    rows.push(diagRow('ok','admin_token認証','成功',''));
  }
  const ago=rep.received_at?Math.max(0,Math.round(now-rep.received_at)):null;
  if(ago==null){
    rows.push(diagRow('ng','端末の最終報告','まだ一度も届いていません',
      '対処: 端末で貸出管理アプリにサーバーURLと端末トークンを保存し、Tailscaleが接続中か確認してください。'));
  }else if(ago<180){
    rows.push(diagRow('ok','端末の最終報告',agoText(ago)+'（正常）',''));
  }else if(ago<900){
    rows.push(diagRow('warn','端末の最終報告',agoText(ago),
      '考えられる原因: 端末のTailscale接続切れ、電池最適化でアプリ停止、圏外。端末画面でVPNアイコンと貸出管理の通知を確認してください。'));
  }else{
    rows.push(diagRow('ng','端末の最終報告',agoText(ago)+'（途絶）',
      '対処: 端末の電源・Tailscale常時接続・電池最適化の除外・貸出管理アプリが停止していないか確認してください。'));
  }
  const pollAgo=(s&&s.last_poll_at)?Math.max(0,Math.round(now-s.last_poll_at)):null;
  if(pollAgo==null){
    rows.push(diagRow('ng','最終ポーリング','記録なし',
      '端末が一度もコマンド取得に来ていません。サーバーURL・端末トークン・Tailscale接続を確認してください。'));
  }else if(pollAgo<180){
    rows.push(diagRow('ok','最終ポーリング',agoText(pollAgo)+'（コマンドは約60秒以内に届きます）',''));
  }else{
    rows.push(diagRow(pollAgo<900?'warn':'ng','最終ポーリング',agoText(pollAgo),
      'コマンドが端末に届いていない可能性があります。端末のTailscale接続とアプリ停止を疑ってください。'));
  }
  if(rep.loc_time){
    const locAgo=Math.max(0,Math.round(now-rep.loc_time/1000));
    const acc=rep.accuracy!=null?'精度 約'+Math.round(rep.accuracy)+'m':'精度不明';
    if(locAgo<900&&rep.accuracy!=null&&rep.accuracy<=100){
      rows.push(diagRow('ok','位置情報',agoText(locAgo)+'取得・'+acc,''));
    }else{
      rows.push(diagRow(locAgo<3600?'warn':'ng','位置情報',agoText(locAgo)+'取得・'+acc,
        '対処: 位置情報の許可が「常に許可」になっているか、端末の位置情報（GPS）がオンか確認してください。'));
    }
  }else{
    rows.push(diagRow('warn','位置情報','まだ取得できていません',
      '対処: 位置情報の許可（常に許可）と端末の位置情報オンを確認してください。'));
  }
  rows.push(diagRow(rep.device_owner?'ok':'ng','デバイスオーナー',
    rep.device_owner?'有効':'無効',
    rep.device_owner?'':'完全管理になっていません。QRプロビジョニングからやり直しが必要です。'));
  rows.push(diagRow(rep.accessibility_running?'ok':'warn','ブロック画面サービス',
    rep.accessibility_running?'動作中':'停止中（suspendで代替中）',
    rep.accessibility_running?'':'ブロックは効いていますが画面表示なしです。端末のユーザー補助設定で貸出管理が有効か確認してください。'));
  rows.push(diagRow(rep.totp_enabled?'ok':'warn','設定画面TOTP',
    rep.totp_enabled?'有効':'未登録',
    rep.totp_enabled?'':'端末で貸出管理アプリを開いてTOTP登録を済ませてください。'));
  if(rep.update_check_result){
    const failed=String(rep.update_check_result).startsWith('失敗');
    const at=rep.update_check_at?new Date(rep.update_check_at).toLocaleString():'';
    rows.push(diagRow(failed?'ng':'ok','アップデート確認',
      esc(rep.update_check_result)+(at?'（'+at+'）':''),
      failed?'対処: 端末のインターネット接続（GitHub到達）を確認し、「アップデートを確認させる」を再実行してください。':''));
  }else{
    rows.push(diagRow('warn','アップデート確認','結果がまだありません',
      '「アップデートを確認させる」を実行すると結果がここに出ます。'));
  }
  if(rep.last_error){
    const at=rep.last_error_at?new Date(rep.last_error_at).toLocaleString():'';
    rows.push(diagRow('warn','端末の直近エラー',esc(rep.last_error)+(at?'（'+at+'）':''),
      'ポーリング失敗の記録です。続く場合は端末のTailscale接続を確認してください。'));
  }
  if(rep.install_result){
    const r=String(rep.install_result);
    const at=rep.install_result_at?new Date(rep.install_result_at).toLocaleString():'';
    const level=r.startsWith('成功')?'ok':r.startsWith('失敗')?'ng':'warn';
    rows.push(diagRow(level,'アプリ強制インストール（直近）',
      esc(rep.install_result_pkg)+'：'+esc(r)+
      (rep.install_result_version?' '+esc(rep.install_result_version):'')+
      (at?'（'+at+'）':''),
      level==='ng'?'対処: 有料アプリ・地域制限・端末非対応・通信失敗などが考えられます。パッケージ名と端末のインターネット接続を確認してください。':
      level==='warn'?'実行中または結果待ちです。数分待って再読み込みしてください。':''));
  }
  if(rep.full_unlock_until){
    const active=rep.full_unlock_active&&rep.full_unlock_until>Date.now();
    const at=rep.full_unlock_started_at?new Date(rep.full_unlock_started_at).toLocaleString():'';
    const src=rep.full_unlock_source==='server'?'管理画面から':rep.full_unlock_source==='device'?'端末側（TOTP解除後）から':'';
    rows.push(diagRow(active?'warn':'ok','制限の一時完全解除（緊急用）',
      active?'現在解除中（'+new Date(rep.full_unlock_until).toLocaleString()+'まで）':'期限切れ・制限中',
      (at?'開始 '+at+' ':'')+src+(active?'。期限が切れると自動で制限に戻ります。「今すぐ制限を戻す」でも復帰できます。':'')));
  }
  if(rep.failsafe_active){
    rows.push(diagRow('ng','フェイルセーフ','作動中（制限を緩めています）',
      'クラッシュ回数 '+(rep.crash_count||0)+'回'+
      (rep.last_crash_summary?'／直近: '+esc(rep.last_crash_summary):'')+
      '。直った版へ更新するか、端末の設定画面から通常モードへ戻してください。'));
  }
  if(rep.backup_codes_remaining!=null){
    const usedAt=rep.backup_code_used_at?new Date(rep.backup_code_used_at).toLocaleString():'';
    rows.push(diagRow(rep.backup_codes_remaining>0?'ok':'warn','バックアップコード',
      '残り '+rep.backup_codes_remaining+'個'+(usedAt?'（直近使用 '+usedAt+'）':''),
      rep.backup_codes_remaining>0?'':'端末の設定画面から再発行してください。'));
  }
  if(rep.accessibility_disabled_count){
    rows.push(diagRow('warn','ブロック画面の無効化検知',
      rep.accessibility_disabled_count+'回'+
      (rep.accessibility_disabled_at?'（直近 '+new Date(rep.accessibility_disabled_at).toLocaleString()+'）':''),
      '無効化されても自動で再有効化し、その間はsuspend方式でブロックを継続します。'));
  }
  if(rep.settings_guard_blocked_count){
    rows.push(diagRow('warn','設定ガード発動',
      rep.settings_guard_blocked_count+'回'+
      (rep.settings_guard_blocked_at?'（直近 '+new Date(rep.settings_guard_blocked_at).toLocaleString()+'）':''),
      '設定アプリの危険画面へのアクセスをブロック画面で戻しました。'));
  }
  if(rep.last_remote_admin_unlock_at){
    rows.push(diagRow('ok','管理者ロック遠隔解除（直近）',
      new Date(rep.last_remote_admin_unlock_at).toLocaleString(),''));
  }
  if(rep.last_remote_op_at){
    rows.push(diagRow('ok','遠隔操作（直近）',
      esc(rep.last_remote_op_action||'')+'（'+
      new Date(rep.last_remote_op_at).toLocaleString()+'）',''));
  }
  if(rep.temp_unlock_pkg){
    const at=rep.temp_unlock_at?new Date(rep.temp_unlock_at).toLocaleString():'';
    const active=rep.temp_unlock_until&&rep.temp_unlock_until>Date.now();
    rows.push(diagRow(active?'warn':'ok','ブロック一時解除（直近）',
      esc(rep.temp_unlock_pkg)+(at?'（'+at+'）':'')+
      (active?'・現在解除中（'+new Date(rep.temp_unlock_until).toLocaleTimeString()+'まで）':'・期限切れ'),
      active?'TOTPコードで一時解除されています。期限が切れると再びブロックされます。':''));
  }
  $('diag').innerHTML=rows.join('');
}

async function refresh(){
  let r;
  try{r=await fetch('/api/admin/status',{headers:headers()});}
  catch(e){diagFetch={state:'down',at:Date.now()};
    $('connbadge').textContent='サーバー不通';$('connbadge').className='badge off';
    renderDiag(null);return;}
  if(!r.ok){diagFetch={state:'auth',at:Date.now()};
    $('status').textContent='認証エラー（管理トークンを確認）';
    $('connbadge').textContent='認証エラー';$('connbadge').className='badge off';
    renderDiag(null);return;}
  diagFetch={state:'ok',at:Date.now()};
  const s=await r.json(), rep=s.last_report||{};
  const agoSec=rep.received_at?Math.max(0,Math.round(Date.now()/1000-rep.received_at)):null;
  const online=agoSec!=null&&agoSec<180;
  const badge=$('connbadge');
  badge.textContent=agoSec==null?'未接続':(online?'● 接続中':'最終接続 '+agoText(agoSec));
  badge.className='badge '+(online?'on':'off');
  const batt=rep.battery;
  $('hero').innerHTML='<div class="hero"><div>'+
    '<div class="model">'+esc(rep.model||'端末未接続')+'</div>'+
    '<div class="meta">Android '+esc(rep.android_version||'-')+
    ' ・ パッチ '+esc(rep.security_patch||'-')+'</div>'+
    '<div class="meta">最終接続 '+(rep.received_at?
      new Date(rep.received_at*1000).toLocaleString()+'（'+agoText(agoSec)+'）':'なし')+'</div></div>'+
    (batt!=null?'<div class="batt"><div class="pct">'+batt+'%</div>'+
      '<div class="lbl">'+(rep.charging?'⚡ 充電中':'電池残量')+'</div>'+
      '<div class="gauge"><i class="'+(batt<=20?'low':batt<=50?'mid':'')+
      '" style="width:'+batt+'%"></i></div></div>':'')+'</div>';
  const blockedCount=(rep.blocked_packages||[]).length;
  $('chips').innerHTML=
    '<span class="chip '+(online?'ok':'ng')+'">'+(online?'● 接続中':'● 未接続')+'</span>'+
    (batt!=null?'<span class="chip '+(batt<=20?'ng':batt<=50?'warn':'ok')+'">電池 <b>'+batt+'%</b>'+(rep.charging?' ⚡':'')+'</span>':'')+
    '<span class="chip '+(blockedCount?'warn':'')+'">ブロック中 <b>'+blockedCount+'件</b></span>'+
    '<span class="chip">管理アプリ <b>v'+(rep.app_version_code??'-')+'</b></span>'+
    (agoSec!=null?'<span class="chip '+(agoSec<180?'ok':agoSec<900?'warn':'ng')+'">最終報告 <b>'+agoText(agoSec)+'</b></span>':'');
  renderDiag(s);
  $('pwstate').textContent=(s.policy&&s.policy.admin_password_hash)?
    '現在の状態: 設定済み（端末の認証画面でパスワードが使えます）':
    '現在の状態: 未設定';
  $('installresult').innerHTML=rep.install_result?
    '<p class="small">直近の結果: <b>'+esc(rep.install_result_pkg)+'</b>：'+
    esc(rep.install_result)+
    (rep.install_result_version?' '+esc(rep.install_result_version):'')+
    (rep.install_result_at?'（'+new Date(rep.install_result_at).toLocaleString()+'）':'')+'</p>':'';
  let rows=[
    ['デバイスオーナー',rep.device_owner?'<span class="pill ok">有効</span>':'<span class="pill ng">無効</span>'],
    ['管理アプリ版','versionCode '+(rep.app_version_code??'-')],
    ['ブロック画面',rep.accessibility_running?'<span class="pill ok">動作中</span>':
      '<span class="pill ng">停止中（suspendで代替）</span>'],
    ['設定画面TOTP',rep.totp_enabled?'<span class="pill ok">有効</span>':
      '<span class="pill ng">未登録</span>'],
    ['Android設定のTOTP保護',rep.settings_totp_protected?
      '<span class="pill ok">保護中</span>':'<span class="pill">OFF</span>'],
    ['ストレージ',rep.storage_free_gb!=null?('空き '+rep.storage_free_gb+'GB / '+rep.storage_total_gb+'GB'):'-'],
    ['ブロック中',(rep.blocked_packages||[]).join(', ')||'なし'],
    ['削除禁止アプリ',(rep.uninstall_blocked_packages||[]).length?
      (rep.uninstall_blocked_packages||[]).join(', ')+
      '（実際に効いているもの: '+
      ((rep.uninstall_blocked_effective||[]).join(', ')||'なし（未導入等）')+'）'
      :'なし'],
    ['アップデート確認',rep.update_check_result?
      esc(rep.update_check_result)+(rep.update_check_at?
        '（'+new Date(rep.update_check_at).toLocaleString()+'）':''):'未実行'],
    ['強制インストール結果',rep.install_result?
      esc(rep.install_result_pkg)+'：'+esc(rep.install_result)+
      (rep.install_result_version?' '+esc(rep.install_result_version):'')+
      (rep.install_result_at?'（'+new Date(rep.install_result_at).toLocaleString()+'）':''):'未実行'],
    ['制限の一時完全解除',rep.full_unlock_until?
      ((rep.full_unlock_active&&rep.full_unlock_until>Date.now())?
        '<span class="pill ng">解除中（'+new Date(rep.full_unlock_until).toLocaleString()+'まで）</span>':
        '制限中（直近の解除は期限切れ）'):'なし'],
    ['ブロック一時解除',rep.temp_unlock_pkg?
      esc(rep.temp_unlock_pkg)+(rep.temp_unlock_at?
        '（'+new Date(rep.temp_unlock_at).toLocaleString()+'）':'')+
        (rep.temp_unlock_until&&rep.temp_unlock_until>Date.now()?
          ' <span class="pill ng">解除中</span>':''):'なし']];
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
    $('uninstall_blocked_packages').value=
      (s.policy.uninstall_blocked_packages||[]).join('\n');
    const allow=new Set(s.policy.settings_allowlist||[]);
    for(const [k] of SETTINGS_CATS)$('allow_'+k).checked=allow.has(k);
    $('settings_allow_patterns').value=
      (s.policy.settings_allow_patterns||[]).join('\n');
    $('settings_deny_patterns').value=
      (s.policy.settings_deny_patterns||[]).join('\n');
    blockedSet=new Set(s.policy.blocked_packages||[]);
    const known=new Set(allApps.map(a=>a.pkg));
    $('blocked_extra').value=[...blockedSet].filter(p=>!known.has(p)).join('\\n');
  }
  renderApps();
}
function renderApps(){
  const q=($('appfilter').value||'').toLowerCase();
  document.querySelectorAll('#apps input[type=checkbox]').forEach(cb=>{
    if(cb.checked)blockedSet.add(cb.value);else blockedSet.delete(cb.value);});
  const list=allApps.filter(a=>!q||a.pkg.toLowerCase().includes(q)||(a.label||'').toLowerCase().includes(q));
  $('apps').innerHTML=list.map(a=>'<label><input type="checkbox" value="'+esc(a.pkg)+'"'+
      (blockedSet.has(a.pkg)?' checked':'')+' onchange="renderApps()"><span>'+esc(a.label)+
      '<span class="pkg">'+esc(a.pkg)+'</span></span></label>').join('')
    ||'<div class="small" style="padding:12px">'+(allApps.length?'該当なし':'アプリ一覧がまだ届いていません')+'</div>';
  $('appcount').textContent='ブロック対象 '+blockedSet.size+' 件 / 全 '+allApps.length+' アプリ';
}

// ---- 確認モーダル（全操作共通） ----
let modalResolve=null;
function showConfirm(o){
  return new Promise(resolve=>{
    modalResolve=resolve;
    const m=$('modal');
    m.className=o.level||'';
    $('mic').textContent=o.icon||'❓';
    $('mtitle').textContent=o.title||'確認';
    $('mdesc').textContent=o.desc||'';
    const tg=$('mtarget');
    if(o.target){tg.style.display='block';tg.textContent=o.target;}
    else tg.style.display='none';
    const inp=$('minput');
    if(o.input){inp.style.display='block';inp.value='';inp.placeholder=o.input;}
    else inp.style.display='none';
    $('mok').textContent=o.okLabel||'実行する';
    $('modalback').classList.add('show');
    if(o.input)setTimeout(()=>inp.focus(),80);
  });
}
function closeModal(val){
  $('modalback').classList.remove('show');
  if(modalResolve){const r=modalResolve;modalResolve=null;r(val);}
}
$('mcancel').onclick=()=>closeModal(false);
$('mok').onclick=()=>{
  const inp=$('minput');
  if(inp.style.display!=='none'&&inp.value.trim()!==inp.placeholder){
    toast('確認のため '+inp.placeholder+' と入力してください');inp.focus();return;
  }
  closeModal(true);
};
$('modalback').addEventListener('click',e=>{if(e.target.id==='modalback')closeModal(false);});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&$('modalback').classList.contains('show'))closeModal(false);
  if(e.key==='Enter'&&$('modalback').classList.contains('show'))$('mok').click();
});
const CMD_INFO={
  locate:{icon:'📍',title:'今すぐ位置取得',level:'',
    desc:'端末に現在の位置情報を送信させます。\n端末の次回ポーリング（最大約60秒）で実行されます。',okLabel:'位置取得する'},
  ring:{icon:'🔔',title:'音を鳴らす',level:'warnlvl',
    desc:'端末でアラーム音量最大の音を約10秒鳴らします。\n周囲に人がいる場合は注意してください。',okLabel:'音を鳴らす'},
  lock:{icon:'🔒',title:'遠隔ロック',level:'warnlvl',
    desc:'端末画面を即座にロックします。\n解除には端末のロック解除操作が必要です。',okLabel:'ロックする'},
  reboot:{icon:'🔄',title:'再起動',level:'warnlvl',
    desc:'端末を再起動します。\n起動直後は数分間、管理サーバーと通信できません。',okLabel:'再起動する'},
  update_check:{icon:'⬆️',title:'アップデートを確認させる',level:'',
    desc:'端末に今すぐアップデート確認を実行させます。\n新しい版があれば自動でダウンロード・インストールされます。\n結果は接続診断に表示されます。',okLabel:'確認させる'},
  totp_reset:{icon:'🔑',title:'TOTPロックをリセット',level:'warnlvl',
    desc:'端末の設定画面TOTPロックを解除し、再登録状態に戻します。\n次に端末で貸出管理アプリを開くまで設定画面には入れません。',okLabel:'リセットする'},
  admin_unlock_remote:{icon:'🔓',title:'管理者ロックを遠隔解除',level:'warnlvl',
    desc:'端末側の認証を省略して、管理者画面を認証済み状態で開かせます。\n実行すると端末に通知が出て、借りる人画面にも表示されます。\n解除後の自動ロックは通常どおり効きます。\n端末の次回ポーリング（最大約60秒）で実行されます。',
    okLabel:'遠隔解除する'},
  full_unlock_end:{icon:'🔒',title:'今すぐ制限を戻す',level:'warnlvl',
    desc:'一時完全制限解除を終了し、元の管理ポリシーをすぐに再適用させます。\n端末の次回ポーリング（最大約60秒）で実行されます。',okLabel:'制限を戻す'},
  wipe:{icon:'⚠️',title:'初期化（ワイプ）',level:'danger',
    desc:'端末を工場出荷状態に初期化します。\n端末内のデータはすべて消え、元に戻せません。\n完全管理の再セットアップも必要になります。',
    okLabel:'初期化する',input:'WIPE'},
};
async function askFullUnlock(min){
  const label=min>=60?(min/60)+'時間':min+'分';
  if(await showConfirm({icon:'🆓',title:'制限を'+label+'一時解除',level:'warnlvl',
    desc:'選んだ時間だけ全ての制限（アプリブロック・各種禁止・常時VPN・設定アプリ保護）を外します。\nデバイスオーナーと管理アプリの削除禁止は維持され、時間が過ぎると自動で制限に戻ります。\n端末の次回ポーリング（最大約60秒）で実行されます。',
    okLabel:label+'解除する'}))
    cmd('full_unlock',String(min));
}
async function askCmd(c){
  const info=CMD_INFO[c];if(!info)return;
  if(await showConfirm(info))cmd(c);
}
function pkgInput(){
  const p=$('pkgname').value.trim();
  if(!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(p)){
    toast('パッケージ名の形式が不正です（例 com.example.app）');return null;}
  return p;
}
async function askInstall(){
  const p=pkgInput();if(!p)return;
  if(await showConfirm({icon:'📦',title:'アプリ強制インストール',level:'',
    desc:'このパッケージをGoogle Playから匿名取得（Aurora経由）し、\n確認なしで端末にインストールします。\n無料アプリのみ・数分かかる場合があります。',
    target:p,okLabel:'インストールする'}))
    cmd('install_package',p);
}
async function askUninstall(){
  const p=pkgInput();if(!p)return;
  if(await showConfirm({icon:'🗑️',title:'アプリをアンインストール',level:'warnlvl',
    desc:'このパッケージを端末から削除します。\nアプリのデータも消えます。',
    target:p,okLabel:'削除する'}))
    cmd('uninstall_package',p);
}
async function askMessage(){
  const t=$('msgtext').value.trim();
  if(!t){toast('メッセージ文面を入力してください');return;}
  if(await showConfirm({icon:'💬',title:'メッセージ送信',level:'',
    desc:'この文面を端末に全画面表示します。',target:'「'+t+'」',okLabel:'送信する'}))
    cmd('message',t);
}
async function askSaveToken(){
  if(await showConfirm({icon:'🔐',title:'管理トークンを保存',level:'',
    desc:'入力した管理トークンをこのブラウザに保存し、\n端末状態を読み込みます。',okLabel:'保存する'}))
    save();
}
async function askSavePolicy(){
  renderApps();
  const extra=$('blocked_extra').value.split('\n').map(x=>x.trim()).filter(Boolean);
  const blocked=new Set([...blockedSet,...extra]);
  const on=BOOLS.filter(k=>$(k).checked)
    .map(k=>(POLICY_LABELS.find(p=>p[0]===k)||[])[1]);
  const vpn=$('always_on_vpn_package').value.trim();
  const settingsProt=$('settings_totp_protected').checked;
  if(await showConfirm({icon:'⚙️',title:'ポリシーとアプリ制限を保存',
    level:(vpn||settingsProt)?'warnlvl':'',
    desc:'次の内容を端末へ反映します（次回ポーリング時）。'+
      (vpn?'\n⚠️ 常時接続VPNを指定しています。パッケージ名が違うと管理サーバーへ届かなくなる恐れがあります。':'')+
      (settingsProt?'\n⚠️ Android設定アプリがTOTP保護されます。開くには認証アプリの6桁コードが必要で、10分間だけ一時解除できます（TOTP未登録の端末では効きません）。':''),
    target:'ブロック対象: '+blocked.size+'件\n有効な制限: '+(on.length?on.join('、'):'なし')+
      '\n位置送信間隔: '+$('location_interval_sec').value+'秒'+
      (vpn?'\n常時接続VPN: '+vpn:''),
    okLabel:'保存する'}))
    savePolicy();
}

async function askSetPassword(){
  const pw=$('adminpw').value;
  if(pw.length<4){toast('パスワードは4文字以上にしてください');return;}
  if(await showConfirm({icon:'🔑',title:'管理パスワードを設定',level:'warnlvl',
    desc:'端末の認証画面でこのパスワードでも入れるようになります。\n次回ポーリングで端末に反映されます。',
    okLabel:'設定する'})){
    try{
      const r=await fetch('/api/admin/password',{method:'POST',headers:headers(),
        body:JSON.stringify({password:pw})});
      toast(r.ok?'パスワードを設定しました':'設定失敗（認証確認）');
      $('adminpw').value='';refresh();
    }catch(e){toast('設定失敗（サーバー不通）');}
  }
}
async function askDisablePassword(){
  if(await showConfirm({icon:'🔑',title:'管理パスワードを無効化',level:'warnlvl',
    desc:'パスワードでは入れなくなります（6桁コードとバックアップコードはそのまま）。',
    okLabel:'無効化する'})){
    try{
      const r=await fetch('/api/admin/password',{method:'POST',headers:headers(),
        body:JSON.stringify({disable:true})});
      toast(r.ok?'無効化しました':'失敗（認証確認）');refresh();
    }catch(e){toast('失敗（サーバー不通）');}
  }
}
async function loadScreenshot(){
  try{
    const r=await fetch('/api/admin/screenshot',{headers:headers()});
    if(!r.ok){toast('スクリーンショットがまだありません');return;}
    const s=await r.json();
    $('shotwrap').innerHTML='<img id="shotimg" alt="端末画面" style="max-width:100%;border-radius:12px;cursor:pointer" src="data:image/jpeg;base64,'+s.image_b64+'">';
    $('shotmeta').textContent='取得時刻: '+(s.at?new Date(s.at).toLocaleString():'-')+'（画像クリックでタップ送信）';
    $('shotimg').onclick=e=>{
      const rect=e.target.getBoundingClientRect();
      const x=Math.round((e.clientX-rect.left)/rect.width*1000);
      const y=Math.round((e.clientY-rect.top)/rect.height*1000);
      cmd('remote_tap',x+','+y);
      toast('タップ送信: '+x+', '+y);
    };
  }catch(e){toast('画像取得失敗（サーバー不通）');}
}
function sendRemoteText(){
  const t=$('remotetext').value;
  if(!t){toast('文字を入力してください');return;}
  cmd('remote_text',t);
}
function sendRemoteLaunch(){
  const p=$('remotepkg').value.trim();
  if(!p){toast('パッケージ名を入力してください');return;}
  cmd('remote_launch',p);
}
function sendRemoteSwipe(){
  const t=$('remoteswipe').value.trim();
  if(!/^\d+,\d+,\d+,\d+$/.test(t)){toast('形式: x1,y1,x2,y2（0〜1000）');return;}
  cmd('remote_swipe',t);
}
async function cmd(c,text){
  try{
    const r=await fetch('/api/admin/command',{method:'POST',headers:headers(),
      body:JSON.stringify({command:c,text:text||''})});
    toast(r.ok?'送信しました: '+c:'送信失敗（認証確認）');
  }catch(e){toast('送信失敗（サーバー不通）');}
}
async function savePolicy(){
  renderApps();
  const extra=$('blocked_extra').value.split('\\n').map(x=>x.trim()).filter(Boolean);
  const body={blocked_packages:[...new Set([...blockedSet,...extra])],
    location_interval_sec:parseInt($('location_interval_sec').value)||300,
    max_time_to_lock_sec:parseInt($('max_time_to_lock_sec').value)||0,
    always_on_vpn_package:$('always_on_vpn_package').value.trim(),
    uninstall_blocked_packages:$('uninstall_blocked_packages').value
      .split('\n').map(x=>x.trim()).filter(Boolean),
    settings_allowlist:SETTINGS_CATS.map(([k])=>k)
      .filter(k=>$('allow_'+k).checked),
    settings_allow_patterns:$('settings_allow_patterns').value
      .split('\n').map(x=>x.trim()).filter(Boolean),
    settings_deny_patterns:$('settings_deny_patterns').value
      .split('\n').map(x=>x.trim()).filter(Boolean)};
  for(const k of BOOLS)body[k]=$(k).checked;
  try{
    const r=await fetch('/api/admin/policy',{method:'POST',headers:headers(),body:JSON.stringify(body)});
    toast(r.ok?'保存しました（次回ポーリングで反映）':'保存失敗（認証確認）');
  }catch(e){toast('保存失敗（サーバー不通）');}
  policyLoaded=false;refresh();
}
refresh();setInterval(refresh,30000);
if('serviceWorker' in navigator){
  navigator.serviceWorker.register('/sw.js').catch(()=>{});
}
</script>
</body>
</html>
"""

MANIFEST = {
    "name": "貸出管理",
    "short_name": "貸出管理",
    "description": "貸出端末リモート管理",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "portrait",
    "theme_color": "#0b1220",
    "background_color": "#0b1220",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png",
         "purpose": "any maskable"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png",
         "purpose": "any maskable"},
    ],
}

SERVICE_WORKER = r"""
const CACHE = 'kasidasi-admin-v1';
const SHELL = ['/', '/manifest.json', '/icon-192.png', '/icon-512.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  // APIは常にネットワーク（キャッシュしない）
  if (url.pathname.startsWith('/api/') || e.request.method !== 'GET') return;
  e.respondWith(
    fetch(e.request).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy));
      return res;
    }).catch(() => caches.match(e.request))
  );
});
"""

_ICON_CACHE = {}

def _png_chunk(tag, data):
    chunk = struct.pack(">I", len(data)) + tag + data
    return chunk + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)

def make_icon(size):
    """単一ファイル運用のためアイコンPNGをその場で生成する（スマホ＋チェック印）。"""
    if size in _ICON_CACHE:
        return _ICON_CACHE[size]
    rows = []
    r_out = size * 0.22
    # スマホ本体（白枠）の矩形
    px0, px1 = size * 0.30, size * 0.70
    py0, py1 = size * 0.16, size * 0.84
    border = size * 0.045
    for y in range(size):
        row = bytearray(b"\x00")
        t = y / max(1, size - 1)
        # 背景グラデーション #1d4ed8 -> #0b1220
        br = int(0x1d + (0x0b - 0x1d) * t)
        bg = int(0x4e + (0x12 - 0x4e) * t)
        bb = int(0xd8 + (0x20 - 0xd8) * t)
        for x in range(size):
            # 角丸マスク
            cx = min(x, size - 1 - x)
            cy = min(y, size - 1 - y)
            if cx < r_out and cy < r_out:
                dx, dy = r_out - cx, r_out - cy
                if dx * dx + dy * dy > r_out * r_out:
                    row += b"\x00\x00\x00\x00"
                    continue
            r, g, b, a = br, bg, bb, 255
            # スマホ枠
            if px0 <= x <= px1 and py0 <= y <= py1:
                inner = (px0 + border <= x <= px1 - border
                         and py0 + border <= y <= py1 - border)
                if not inner:
                    r, g, b = 255, 255, 255
                else:
                    r, g, b = 0x0e, 0x1a, 0x33
                    # チェック印（緑）
                    u = (x - px0) / (px1 - px0)
                    v = (y - py0) / (py1 - py0)
                    # 2本の線分への距離で判定
                    def seg_dist(u, v, x1, y1, x2, y2):
                        dx, dy = x2 - x1, y2 - y1
                        tt = max(0.0, min(1.0, ((u - x1) * dx + (v - y1) * dy)
                                          / (dx * dx + dy * dy)))
                        ex, ey = u - (x1 + tt * dx), v - (y1 + tt * dy)
                        return (ex * ex + ey * ey) ** 0.5
                    if min(seg_dist(u, v, 0.28, 0.52, 0.45, 0.68),
                           seg_dist(u, v, 0.45, 0.68, 0.75, 0.34)) < 0.075:
                        r, g, b = 0x4a, 0xde, 0x80
            row += bytes((r, g, b, a))
        rows.append(bytes(row))
    raw = b"".join(rows)
    png = (b"\x89PNG\r\n\x1a\n"
           + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
           + _png_chunk(b"IDAT", zlib.compress(raw, 6))
           + _png_chunk(b"IEND", b""))
    _ICON_CACHE[size] = png
    return png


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

    def send_bytes(self, body, content_type, cache="no-cache"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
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
            self.send_bytes(ADMIN_HTML.encode(), "text/html; charset=utf-8")
        elif path == "/manifest.json":
            self.send_bytes(json.dumps(MANIFEST, ensure_ascii=False).encode(),
                            "application/manifest+json; charset=utf-8")
        elif path == "/sw.js":
            self.send_bytes(SERVICE_WORKER.encode(),
                            "application/javascript; charset=utf-8")
        elif path in ("/icon-192.png", "/icon-512.png"):
            size = 192 if "192" in path else 512
            self.send_bytes(make_icon(size), "image/png",
                            cache="public, max-age=86400")
        elif path == "/api/device/poll":
            if not token_ok(self.headers.get("Authorization"), CONFIG["device_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            STATE["last_poll_at"] = int(time.time())
            cmds = STATE["commands"]
            STATE["commands"] = []
            save_state(STATE)
            self.send_json({"policy": STATE["policy"], "commands": cmds})
        elif path == "/api/admin/screenshot":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            shot_path = os.path.join(BASE, "screenshot.json")
            if not os.path.exists(shot_path):
                return self.send_json({"error": "no screenshot"}, 404)
            with open(shot_path) as f:
                self.send_json(json.load(f))
        elif path == "/api/admin/status":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            self.send_json({"policy": STATE["policy"],
                            "last_report": STATE["last_report"],
                            "last_poll_at": STATE.get("last_poll_at"),
                            "server_time": int(time.time()),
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
        elif path == "/api/device/screenshot":
            if not token_ok(self.headers.get("Authorization"), CONFIG["device_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            body = self.read_json()
            b64 = str(body.get("image_b64") or "")
            if not b64 or len(b64) > 4_000_000:
                return self.send_json({"error": "bad image"}, 400)
            shot = {"image_b64": b64,
                    "width": int(body.get("width") or 0),
                    "height": int(body.get("height") or 0),
                    "at": int(body.get("at") or 0),
                    "received_at": int(time.time())}
            with open(os.path.join(BASE, "screenshot.json"), "w") as f:
                json.dump(shot, f)
            self.send_json({"ok": True})
        elif path == "/api/admin/password":
            if not token_ok(self.headers.get("Authorization"), CONFIG["admin_token"]):
                return self.send_json({"error": "unauthorized"}, 401)
            body = self.read_json()
            if body.get("disable"):
                STATE["policy"]["admin_password_salt"] = ""
                STATE["policy"]["admin_password_hash"] = ""
            else:
                pw = str(body.get("password") or "")
                if len(pw) < 4:
                    return self.send_json(
                        {"error": "password too short (4+ chars)"}, 400)
                salt = secrets.token_bytes(16)
                dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt,
                                         100_000, dklen=32)
                STATE["policy"]["admin_password_salt"] = salt.hex()
                STATE["policy"]["admin_password_hash"] = dk.hex()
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
            if "uninstall_blocked_packages" in body:
                policy["uninstall_blocked_packages"] = [
                    str(x).strip() for x in
                    body.get("uninstall_blocked_packages", [])
                    if str(x).strip()]
            for k in ("settings_allowlist", "settings_allow_patterns",
                      "settings_deny_patterns"):
                if k in body:
                    policy[k] = [str(x).strip()[:200] for x in
                                 body.get(k, []) if str(x).strip()]
                else:
                    policy[k] = STATE["policy"].get(
                        k, POLICY_DEFAULTS[k])
            for k in BOOL_KEYS:
                policy[k] = bool(body.get(k, False))
            policy["location_interval_sec"] = max(
                60, int(body.get("location_interval_sec", 300)))
            policy["max_time_to_lock_sec"] = max(
                0, int(body.get("max_time_to_lock_sec", 0)))
            policy["always_on_vpn_package"] = str(
                body.get("always_on_vpn_package") or "").strip()
            # 管理パスワードのハッシュはポリシーフォームでは触らない
            for k in ("admin_password_salt", "admin_password_hash"):
                policy[k] = STATE["policy"].get(k, "")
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
