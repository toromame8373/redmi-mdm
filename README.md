# 貸出管理（自作MDM）

Redmi 12 5Gを友達に貸すための自作デバイス管理。**友達の同意が前提**で、端末側には
常駐通知「貸出管理が動作中です」とアプリ画面の説明が出ます。隠れて監視する形ではありません。

## できること

- 位置情報の取得（既定5分ごと、管理画面で変更可・最小60秒。電池配慮で通常は最終既知位置を使い、古い場合のみ最大20秒GPS単発取得）
- アプリの起動ブロック（DevicePolicyManagerのsuspend。ブロック中アプリは起動不可）
- 遠隔ロック（lockNow）
- アプリのインストール制限（DISALLOW_INSTALL_APPS）
- 管理画面（Web）: 位置表示（OpenStreetMapリンク）、ロック／位置取得指示、ブロックリスト編集、インストール制限オンオフ、インストール済みアプリ一覧
- 自動アップデート（v0.2.0 / versionCode 2以降）: 起動時と6時間ごとに
  GitHubリポジトリ直下の `version.json` を確認し、新しいversionCodeがあれば
  APKをダウンロード、SHA256照合のうえPackageInstallerで無言インストール
  （デバイスオーナー前提。失敗時は30分後に再試行）

## できないこと

- **eSIMの遠隔操作**（有効化・無効化・プロファイル切替）はAndroidアプリからはできません。キャリア側の機能です。
- 画面の遠隔閲覧、通話・メッセージ内容の取得は実装していません。

## 構成

- `app/` Androidアプリ（Kotlin、単一ファイル `Main.kt`、デバイスオーナー動作）
- `server/server.py` 管理サーバー（Python標準ライブラリのみ、状態は `state.json`）
- `redmi-mdm.apk` ビルド済みAPK（デバッグ鍵署名、693KB）
- `build-apk.sh` Gradleなし手動ビルド（`tools/` のbuild-tools 34／platform 34／kotlinc使用）
- 認証はトークン方式。管理用と端末用を分ける。コードへの埋め込みなし
  （サーバーは `config.json`、端末はアプリ画面で入力し端末内に保存）

端末は60秒ごとにサーバーへポーリングし、ポリシー適用＋コマンド実行＋状態報告を行います。
そのためロック等の指示は最大約60秒遅れます。

## サーバー設置（OCI・Tailscale経由、設置済み）

2026-12-23にOCIへ設置済みです。

- 配置先: OCI `~/redmi-mdm/`（`server.py`、`config.json`、状態は `state.json`）
- systemdサービス `redmi-mdm` として常駐（`enable` 済み、再起動後も自動開始）
- 待受: Tailscale IP `100.106.56.70:8765` のみ（インターネットには公開していません）
- トークン: 管理用／端末用をOCI上で生成し `~/redmi-mdm/config.json`（0600）に保存。
  値はこのREADMEやチャットには書きません。確認はOCIにSSHして同ファイルを見ること
- 確認済み: 管理画面トップ応答、トークンなしは認証エラー、管理用／端末用トークンで
  それぞれのエンドポイントが応答すること

再設置する場合:

```bash
cd server
cp config.example.json config.json
# config.json の admin_token / device_token をランダムな長い文字列に変更
python3 server.py   # 既定ポート8765
```

**注意**: 素のHTTPなので、インターネットに直接公開せず、
Tailscale等のVPN内、またはHTTPSリバースプロキシ越しで使うこと。

## 端末側のTailscale設定

貸出端末からTailscale IPへ届くよう、端末にもTailscaleを入れます。

1. Redmi 12 5GにTailscaleアプリをインストールし、自分のTailscaleアカウントで
   サインインして同じネットワークに参加させる
2. TailscaleのVPN接続をオンにし、常時接続（Always-on VPN）に設定する
   （切れると管理サーバーへ届かなくなります）
3. 貸出管理アプリを開き、サーバーURLに `http://100.106.56.70:8765`、
   端末トークンにOCIの `~/redmi-mdm/config.json` の `device_token` の値を入力して
   「保存して開始」
4. 管理画面は、Tailscaleに繋がった自分の端末から `http://100.106.56.70:8765` を開き、
   管理用トークン（`admin_token`）を入力する
5. 友達には、管理下にあることと、Tailscaleが常時接続になっていることを説明してから渡す

## 端末セットアップ（Redmi 12 5G）

デバイスオーナー化は**初期化直後・アカウントが1つもない状態**でのみ可能です。

1. 端末を工場出荷時リセット。初期設定でGoogleアカウントのサインインをスキップ
2. 開発者オプションを有効化し「USBデバッグ」と「USBデバッグ（セキュリティ設定）」をオン
3. PCとUSB接続し、APKをインストールしてデバイスオーナーに設定:

```powershell
adb install redmi-mdm.apk
adb shell dpm set-device-owner com.zynpu.mdm/.AdminReceiver
```

4. 端末でアプリを開き、サーバーURLと端末トークンを入力して「保存して開始」
5. 位置情報の許可を求められたら許可（デバイスオーナー時は自動付与を試みます）
6. 友達に、管理下にあること（位置送信・制限・遠隔ロック）を説明してから渡す

解除（返却後）: 管理画面でブロック解除・インストール制限オフにして端末に反映させてから、
端末を初期化するのが確実です。デバイスオーナーは通常のアンインストールでは外せません。

## 自動アップデート

アプリは起動時と6時間ごとに
`https://raw.githubusercontent.com/toromame8373/redmi-mdm/main/version.json`
を取得します。`versionCode` が現在より大きければ、`url` のAPKをダウンロードして
`sha256` と照合し、一致した場合のみPackageInstallerセッションで無言インストール
します（デバイスオーナー前提）。

**初回だけ手動更新が必要です。** 自動アップデート機能が入ったv0.2.0
（versionCode 2）より前の版には更新確認の仕組み自体がないため、新APKを
一度だけ手動で上書きインストールしてください（ブラウザでAPK URLを開くか
`adb install -r redmi-mdm.apk`）。以降の更新は自動で入ります。

新しい版を出すときは、`build-apk.sh` の `--version-code` を上げてビルドし、
リポジトリ直下の `redmi-mdm.apk` と `version.json`
（versionCodeと新APKのSHA256）を合わせて更新してください。
署名鍵（`debug.keystore`）が変わると更新インストールできません。

## 未確認事項（実機未確認）

- Redmi 12 5G実機でのデバイスオーナー設定可否（MIUI/HyperOSの制限で弾かれる可能性）
- HyperOSの電池最適化でフォアグラウンドサービス／ポーリングが止まらないか
  （止まる場合は電池最適化の除外設定が必要）
- setPackagesSuspended によるブロック表示の出方、システムアプリのブロック可否
- DISALLOW_INSTALL_APPS がPlayストア経由インストールまで止めるか
- 位置権限の自動付与（setPermissionGrantState）がHyperOSで通るか
- 再起動後の自動開始（BOOT_COMPLETED）
- APKはデバッグ鍵署名。実用上は問題ないが、鍵を失うと更新インストールができない
  （`debug.keystore` を保管すること）
- サーバーはOCIへ設置済みで、Tailscale IP経由の応答と認証を確認済み。
  ただし貸出端末（Redmi 12 5G＋Tailscale）からの実接続は未確認
- Tailscaleの常時接続がHyperOSで維持されるか、電池最適化で切れないかは未確認
