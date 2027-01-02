# JYRAC 統合認証基盤 Casdoor + Go製 IPゲート（`casdoor` / `auth.jyrac.stki.org`）運用・保守マニュアル

日本若者防災復興協会（JYRAC）の全内部システム（Vikunja / Directus / Vaultwarden / OpenBao / 広報局ポータル / PR Hub / SafeGate 等）のシングルサインオン（OIDC / OAuth 2.0）を担う **統合認証基盤（IdP）** のリポジトリです。

公式 `casbin/casdoor` コンテナの前段に **標準ライブラリのみで実装されたカスタム Go 製 IPゲート兼プロセス監視（`gate`）** を配置し、**Litestream（NetBird 経由のリアルタイム SQLite レプリケーション）**、**OpenBao（KV + 内部PKI自動証明書発行）**、および **NetBird 2段階ピア切替（一時ピア → 固定ピア）** を組み合わせたゼロトラスト構成で稼働しています。

本ドキュメントは、**情報部のインフラ管理者・引き継ぎ開発者が「3つの通信口（公開口・内部口A・内部口B）の仕組み」「クライアントアプリの追加・シークレット同期」「緊急時のゲート開放」「安全なデプロイ手順」を迷わず実施できるよう**まとめた解説書です。

---

## 目次

1. [システム全体像と3つの通信口（公開口・内部口A・内部口B）](#1-システム全体像と3つの通信口公開口内部口a内部口b)
2. [コンテナ起動・2段階 NetBird 固定ピア切替・DB復元フロー](#2-コンテナ起動2段階-netbird-固定ピア切替db復元フロー)
3. [フォルダ・全ファイル構成一覧](#3-フォルダ全ファイル構成一覧)
4. [Go製 IPゲート（`gate`）の判定ロジックと内部口ファイアウォール](#4-go製-ipゲートgateの判定ロジックと内部口ファイアウォール)
5. [データ永続化（SQLite + Litestream + NetBird S3中継）](#5-データ永続化sqlite--litestream--netbird-s3中継)
6. [環境変数・OpenBao（KV / PKI）・GitHub Secrets 一覧](#6-環境変数openbaokv--pkigithub-secrets-一覧)
7. [CI/CD・OIDCシークレット一括同期・死活＆証明書監視](#7-cicdoidcシークレット一括同期死活証明書監視)
8. [【逆引き】やりたいこと別・運用＆改修ガイド](#8-逆引きやりたいこと別運用改修ガイド)
9. [【重要】コード解析で判明した運用上の落とし穴・注意事項](#9-重要コード解析で判明した運用上の落とし穴注意事項)

---

## 1. システム全体像と3つの通信口（公開口・内部口A・内部口B）

Casdoor 本体（`/server`）はコンテナ内部の `127.0.0.1:3457` でのみ待ち受け、外部および閉域網からのすべての通信は前段の **Go製ゲート（`/app/gate`）** が3つのポートに役割を分けて検査・中継します。

```mermaid
flowchart LR
    subgraph Public["インターネット / Cloudflare"]
        Browser["利用者ブラウザ<br/>(ログイン画面操作)"]
        CFWorker["Cloudflare Workers<br/>(pr / pr-hub 等)"]
    end

    subgraph Mesh["NetBird 閉域網"]
        InternalApps["内部アプリ群<br/>(Vikunja / Directus /<br/>Vaultwarden / OpenBao)"]
        Actions["GitHub Actions /<br/>casdoor-sync"]
        Bao["OpenBao Server<br/>(KV + PKI)"]
        Rclone["rclone S3 Gateway<br/>(Google Drive バックエンド)"]
    end

    subgraph Container["Render Container (casdoor)"]
        PortPub["公開口 :8000 (HTTP)<br/>IP許可リスト + Worker署名例外"]
        PortA["内部口 A 127.0.0.1:8443 (TLS 1.3)<br/>OIDC サーバー間通信専用"]
        PortB["内部口 B 127.0.0.1:8444 (TLS 1.3)<br/>管理API + JYRAC同期専用"]
        Casdoor["Casdoor 本体 (/server)<br/>127.0.0.1:3457"]
        DB[("/data/casdoor.db<br/>(SQLite)")]
        LS["Litestream + nbtcp<br/>(127.0.0.2:8210)"]
    end

    Browser -->|"CF-Connecting-IP 検査"| PortPub
    CFWorker -->|"X-Gate-Signature (gate-v1)"| PortPub
    InternalApps -->|"NetBird 転送"| PortA
    Actions -->|"NetBird ACL 限定"| PortB

    PortPub --> Casdoor
    PortA --> Casdoor
    PortB --> Casdoor
    Casdoor <--> DB
    DB --> LS -->|"TLS 1.3 over SOCKS5"| Rclone
    Container -.->|"起動時 Unwrap / PKI発行"| Bao
```

### 3つの通信口の役割比較

| 通信口 | 待ち受け | 利用者 | 防御・許可ルール |
| :--- | :--- | :--- | :--- |
| **公開口** | `0.0.0.0:8000`<br/>（Cloudflare経由） | ブラウザ利用者、Cloudflare Workers、Watchdog | ・`/gate/healthz` は無条件応答（証明書期限ヘッダー付）<br/>・`CF-Connecting-IP` を30秒ごとに取得する許可/拒否CIDRリストで検査（`GATE_MODE=enforce`）<br/>・未許可ブラウザは `gate.jyrac.stki.org` へ案内リダイレクト<br/>・Cloudflare Workers は `GATE_SIGNED_SECRET` による HMAC 署名付きリクエストのみ2パス限定で通過 |
| **内部口 A** | `127.0.0.1:8443`<br/>（TLS 1.3 必須） | NetBird 内の各アプリ（Vikunja, Directus, Vaultwarden, OpenBao） | OIDC サーバー間通信の **6パターンのみ完全一致許可**（`openid-configuration`, `jwks`, `/api/login/oauth/access_token`, `/api/userinfo`） |
| **内部口 B** | `127.0.0.1:8444`<br/>（TLS 1.3 必須） | GitHub Actions（`sync-client-secrets`）および `casdoor-sync` | ・`admin` 組織アプリの取得・更新（2パス）<br/>・`JYRAC` 組織ユーザー/グループの同期（**JSON本文を検査し、管理者権限付与や他組織書換・削除APIを完全遮断**） |

---

## 2. コンテナ起動・2段階 NetBird 固定ピア切替・DB復元フロー

Render のローリングデプロイ中（旧コンテナと新コンテナが同時に存在する時間帯）に「固定 NetBird IP の奪い合い」や「空DBでの誤起動」が起きないよう、[`openbao/entrypoint.sh`](openbao/entrypoint.sh) と [`openbao/start.sh`](openbao/start.sh) で緻密な順序制御を行っています。

1. **段階1：一時ピア接続 (`netbird-up.sh`)**: 使い捨ての `NB_SETUP_KEY` で仮ホスト名 `casdoor-boot` として NetBird に接続（`127.0.0.1:1080` SOCKS5 開設）し、環境変数からキーを即削除。
2. **S3中継起動 (`nbtcp`)**: `127.0.0.2:8210` で待ち受け、NetBird SOCKS5 越しに `rclone` S3 サーバーへ TLS 1.3 接続するローカル中継を起動。
3. **OpenBao Unwrap ＆ 証明書取得**:
   - `OPENBAO_WRAPPED_TOKEN`（1回使い切り）を Unwrap してトークンを取得。
   - KV からフォールバック用 TLS 証明書と、固定ピア設定（`netbird_config_b64`）を取得。
   - 一時 OpenBao Agent（`cert-once.hcl`）を最大60秒だけ動かし、OpenBao 内部 PKI（`pki_int/issue/casdoor`）から **有効期間90日（`2160h`）のサーバ証明書** を `/tmp/tls/pki/` にワンショット発行（失敗時は KV の自己署名証明書へ自動フォールバック）。
4. **DB復元 ＆ Gate / Casdoor 起動 (`agent.hcl` → `start.sh` → `gate` → `/server`)**:
   - 常駐 OpenBao Agent が S3鍵・ポリシー署名鍵・Worker例外署名鍵を `GATE_*` 環境変数に注入し、プロキシ環境変数を外して `/start.sh` を起動。
   - `litestream restore` で S3 から `/data/casdoor.db` を復元（**バックアップ先が見えない場合は空DBで立ち上げず安全停止**）。
   - `litestream replicate -exec /app/gate` が Gate を起動し、Gate が `GATE_*` 環境変数を除去した上で Casdoor（`/server`）を子プロセス起動。
   - Gate は Casdoor の `/api/health` が `200` を返すまで公開ポート `8000` を開かず待機（最大600秒、`GATE_WAIT_READY_SEC=600`）し、準備完了後に公開口と内部口 A/B を同時にオープン。
5. **段階2：固定ピアへの遅延切替 (`netbird-swap.sh`)**:
   - `/gate/healthz` が応答し始めてから **45秒待機**（Render が旧コンテナを停止するのを待つ）したのち、バックグラウンドで固定 NetBird ピア設定（`NB_ENABLE_NETSTACK_LOCAL_FORWARDING=true`）へ切り替え、NetBird 固定IP上で内部口 `8443` / `8444` の着信を開始します。

---

## 3. フォルダ・全ファイル構成一覧

```text
casdoor-main/
├── Dockerfile                           # マルチステージビルド（gate + nbtcp + Litestream + NetBird + OpenBao + Casdoor）
├── render.yaml                          # Render サービス定義（PORT=8000固定, autoDeploy: false, GATE_MODE=enforce）
├── renovate.json                        # Renovate 自動更新設定（Casdoor / Go / Alpine / OpenBao / NetBird / Litestream）
├── conf/
│   └── app.conf                         # Casdoor 本体設定（127.0.0.1:3457 待ち受け、SQLite /data/casdoor.db）
│
├── gate.go                              # Go製 IPゲート本体（公開プロキシ・CF-Connecting-IP判定・ヘルスチェック・子プロセス管理）
├── policy.go                            # gate-allow Worker からの許可/拒否CIDRリスト30秒ポーリング（gate-policy-v1署名）
├── rules.go                             # 内部口 A（OIDC 6種）および内部口 B（管理API・JYRAC同期JSON検査）の厳格ルール
├── internal.go                          # 内部口 A/B の TLS 1.3 サーバ構築・PKI/KV証明書ロードとフォールバック制御
├── signed.go                            # Cloudflare Worker 向けの HMAC-SHA256 (gate-v1) 署名検証・リプレイ防止ナンス管理
├── nbtcp.go                             # NetBird SOCKS5 経由の TCP / Upstream TLS 1.3 中継ツール（Litestream → rclone S3用）
├── gate_test.go                         # gate.go / rules.go / internal.go の単体テスト
├── policy_test.go                       # CIDR パース・ポリシー判定の単体テスト
├── signed_test.go                       # gate-v1 署名・固定テストベクトル・リプレイ防止の単体テスト
├── internal_cert_test.go                # 内部口 TLS 証明書の期限切れ・フォールバックの単体テスト
│
├── openbao/                             # ゼロトラスト起動・証明書・NetBird・Litestream 設定群
│   ├── entrypoint.sh                    # コンテナ起動オーケストレーション（NetBird → Unwrap → PKI発行 → 遅延ピア切替 → Agent）
│   ├── start.sh                         # rclone 到達確認 → Litestream DB復元 → Litestream 常駐レプリケーション + gate起動
│   ├── agent.hcl                        # 常駐 OpenBao Agent 設定（S3鍵・ポリシー鍵・署名例外鍵を注入）
│   ├── cert-once.hcl                    # 起動時1回限りの PKI 内部TLS証明書発行用 OpenBao Agent 設定
│   ├── litestream.yml                   # SQLite (/data/casdoor.db) → S3 (127.0.0.2:8210) レプリケーション周期設定
│   ├── netbird-up.sh                    # 段階1：使い捨てキーによる一時ブートピア接続スクリプト
│   ├── netbird-swap.sh                  # 段階2：固定IPピアへの無停止切り替え＆失敗時ロールバックスクリプト
│   ├── netbird-register.sh              # 【初回登録専用】別サービス上で NB_REGISTER_MODE=1 で固定ピア設定を作るスクリプト
│   ├── ca.crt                           # OpenBao / 内部PKI ルートCA証明書（公開情報）
│   └── rclone-ca.crt                    # rclone S3 サーバー検証用CA証明書（公開情報）
│
├── tools/
│   └── gen-internal-cert.sh             # KVフォールバック用の365日自己署名ECDSA証明書生成スクリプト
│
└── .github/workflows/                   # 運用自動化・テスト・監視ワークフロー群
    ├── deploy-secrets.yml               # 【手動実行】一時NetBird鍵 & OpenBao Wrapped Tokenを発行しRenderへデプロイ
    ├── sync-client-secrets.yml          # 【手動実行】Casdoor内8アプリの clientSecret を OpenBao KV/OIDC & Cloudflare へ同期/ローテ
    ├── watchdog.yml                     # 死活監視 ＆ 内部TLS証明書の残り30日自動更新・非PKIフォールバック検知
    ├── verify-update.yml                # Renovate PR の多段カナリア検証（directus稼働20h＋直近90分以内のDBバックアップ確認）
    ├── gate-test.yml                    # *.go 変更時の自動 gofmt / go vet / go test -race 実行
    └── trivy.yml                        # Dockerイメージの定期脆弱性スキャン＆Discord Webhook通知
```

---

## 4. Go製 IPゲート（`gate`）の判定ロジックと内部口ファイアウォール

### 公開口（`:8000`）のアクセス判定順序（`gate.go` / `policy.go` / `signed.go`）
1. **`GET /gate/healthz`**: IP制限対象外。上流 Casdoor `/api/health` が応答していれば `200 ok` とともに `X-Gate-Internal-Cert-Expires` / `X-Gate-Internal-Cert-Source` ヘッダーを返します。
2. **ポリシー＆Cloudflareヘッダー検証**:
   - `CF-Connecting-IP` が単一の有効なIPでないリクエストは即座に `403`（Cloudflare を迂回した直アクセス遮断）。
   - `denylist`（拒否リスト）に一致するIPは**例外ルールより優先して遮断**（ブラウザアクセスなら `GATE_DENIED_URL?ip=<IP>` へリダイレクト）。
   - `allowlist`（許可リスト）に一致する有効期限内のIPは通過。
3. **署名付き例外（Cloudflare Workers 用 `signed_exception`）**:
   - 許可リスト外のIPであっても、`X-Gate-Timestamp`（±60秒以内）・`X-Gate-Nonce`（再利用不可）・`X-Gate-Signature`（`GATE_SIGNED_SECRET` による `gate-v1` HMAC-SHA256）が正しく、かつ以下の **2パス（クエリ無し）** のいずれかであれば通過します。
     - `POST /api/login/oauth/access_token`
     - `GET /.well-known/jwks`
4. **未許可IPの扱い**:
   - `GATE_MODE=enforce`（本番既定）のとき、ブラウザ画面遷移なら `https://gate.jyrac.stki.org/`（IP許可案内ページ）へ `302` リダイレクトし、API呼び出しなら `403 Forbidden` を返します。

### 内部口 B（`:8444`）の JSON ボディ検査ファイアウォール（`rules.go`）
Google Workspace から Casdoor へユーザー・グループを同期する `casdoor-sync` は強力な管理者アプリ資格情報を使うため、万一同期元が侵害されても被害が広がらないよう、Gate 層でリクエストボディをパースして以下を強制しています。
- 削除系API（`delete-user`, `delete-group` 等）は一切通さない。
- 操作対象は `owner == "JYRAC"` のみ（`admin` 組織や `built-in` 組織のユーザーは変更不可）。
- `isAdmin: true` / `isGlobalAdmin: true` を含むユーザー追加・更新は `403` で拒否（権限昇格防止）。
- `update-user` は `columns` クエリ指定が必須で、`email,display_name,is_forbidden,properties,groups` 以外のカラム更新を拒否。

---

## 5. データ永続化（SQLite + Litestream + NetBird S3中継）

Render 無料プランのコンテナは再デプロイ時にローカルディスクが初期化されるため、[`openbao/litestream.yml`](openbao/litestream.yml) によって SQLite DB（`/data/casdoor.db`）を NetBird 閉域網上の `rclone` S3 互換ストレージ（バケット `casdoor-db`）へ継続レプリケーションしています。

- **同期サイクル**: WAL変更を **1分間隔（`sync-interval: 1m`）** でS3へ送信、24時間ごとにスナップショット作成（保持期間48時間。別途 `JYRAC/backup` リポジトリ側で長期ダンプを保管）。
- **通信経路**: Litestream → `http://127.0.0.2:8210`（ローカル `nbtcp`）→ TLS 1.3 暗号化＆証明書検証（`/etc/openbao/s3-trust.crt`）→ NetBird SOCKS5 → `rclone.netbird.cloud:8210`。

---

## 6. 環境変数・OpenBao（KV / PKI）・GitHub Secrets 一覧

### ① OpenBao に格納されている秘密情報

| パス | キー名 | 用途 |
| :--- | :--- | :--- |
| `kv/secrets/casdoor/config` | `gate_signed_secret` | Cloudflare Worker 署名例外（`gate-v1`）の共有シークレット（32文字以上） |
| `kv/secrets/casdoor/config` | `netbird_config_b64` | Casdoor 固定 NetBird ピアの `config.json`（Base64文字列） |
| `kv/secrets/casdoor/config` | `tls_cert_pem` / `tls_key_pem` | PKI 発行失敗時のフォールバック用 自己署名 TLS 証明書・秘密鍵 |
| `kv/secrets/shared/rclone-gdrive` | `access_key` / `secret_key` | Litestream が `rclone` S3 に読み書きするためのアクセスキー |
| `kv/secrets/shared/gate` | `gate_policy_key` | `gate-allow` Worker から許可/拒否CIDRを取得する `gate-policy-v1` 署名鍵（32文字以上） |
| `pki_int/issue/casdoor` | （動的PKI発行） | `common_name=auth.jyrac.stki.org` の90日有効TLS証明書を起動時に発行 |
| `kv/secrets/casdoor/admin-client` | `client_id` / `client_secret` | `sync-client-secrets.yml` が内部口 B を呼ぶための管理アプリ資格情報 |
| `kv/secrets/casdoor/cloudflare` | `api_token` / `account_id` | `sync-client-secrets.yml` が Cloudflare Workers の Secret を更新するためのAPIトークン |

### ② GitHub Actions Secrets（本リポジトリ用）

| Secret名 | 用途 |
| :--- | :--- |
| `NETBIRD_SETUP_KEY_ACTIONS` | GitHub Actions ランナーが NetBird 閉域網（OpenBao・内部口B）へ入るためのキー |
| `NETBIRD_API_TOKEN` | デプロイ時に一時ブート用 NetBird Setup Key を自動発行するAPIトークン |
| `NB_GROUP_ID_APP_CASDOOR` | 一時ブートピアに付与する NetBird グループID |
| `RENDER_API_KEY` | Render API 操作用キー |
| `RENDER_CASDOOR_SERVICE_ID` | Render 上の `casdoor` サービスID |
| `DISCORD_WEBHOOK_URL` | `trivy.yml` 脆弱性通知用 Discord Webhook |

---

## 7. CI/CD・OIDCシークレット一括同期・死活＆証明書監視

| ワークフロー | トリガー | 機能概要 |
| :--- | :--- | :--- |
| **`deploy-secrets.yml`**<br/>(`Deploy casdoor secrets`) | **手動（`workflow_dispatch`）** または Watchdog / Verify からの呼び出し | 一時 NetBird キーと OpenBao Wrapped Token を発行して Render 環境変数を更新し、デプロイを開始します（※ **`main` への push では自動実行されません！** [9章 ① 参照](#9-重要コード解析で判明した運用上の落とし穴注意事項)）。 |
| **`sync-client-secrets.yml`**<br/>(`Sync Casdoor client secrets`) | **手動（`workflow_dispatch`）**<br/>(`mode: sync / rotate`, `only`) | Casdoor 上の全8アプリ（`vikunja`, `directus`, `vaultwarden`, `openbao`, `pr_portal`, `safegate`, `weather_bot_admin_panel`, `jyrac-pr-hub`）の `clientSecret` を読み取り、各アプリの OpenBao KV / OIDC 設定および Cloudflare Workers Secret へ一括反映（`sync`）または新規生成ローテーション（`rotate`、失敗時自動ロールバック付）します。 |
| **`watchdog.yml`**<br/>(`casdoor watchdog`) | 外部スケジューラからの `workflow_dispatch` | `/gate/healthz` を監視し、① `503`/`000` ダウン時（15分クールダウン）、または ② **内部口 TLS 証明書の残り有効日数が30日未満** になったとき（24時間クールダウン）に自動で `deploy-secrets.yml` を起動して復旧・証明書再発行を行います。また証明書が `pki` 以外（`kv-fallback` 等）に落ちている場合はジョブを失敗させて管理者に警告します。 |
| **`verify-update.yml`**<br/>(`Verify and merge dependency update`) | 手動 / 定期 `workflow_dispatch` | Renovate の `Dockerfile` 更新PRに対し、**① 前段カナリア（`JYRAC/directus`）で同一版が20時間以上稼働済み** かつ **② `JYRAC/backup` に90分以内の最新DBダンプが存在する** ことを確認してから `wrap_ttl=600s` で検証デプロイ → 合格で自動マージ、失敗で即ロールバックします。 |
| **`gate-test.yml`** | `*.go` の push / PR | Go製ゲートのフォーマット検査（`gofmt`）、静的解析（`go vet`）、競合検出付き単体テスト（`go test -race`）を実行します。 |

---

## 8. 【逆引き】やりたいこと別・運用＆改修ガイド

### Q1. コード変更後に本番デプロイ（または手動再起動）したい
1. GitHub の **Actions** タブ ＞ **`Deploy casdoor secrets`** ＞ **`Run workflow`** を開きます。
2. ⚠️ **`wrap_ttl` の入力に注意**:
   - 設定反映や単純再起動（Dockerキャッシュが効く場合）は既定の `60s` でも通りますが、**`Dockerfile` や `*.go` 等を変更してイメージの再ビルドが走る場合は必ず `wrap_ttl` を `600s` に変更してから実行してください**（ビルドに1分以上かかると `60s` では起動前にトークンが失効します）。

### Q2. 新しい連携アプリ（OIDCクライアント）を追加してシークレット自動同期に載せたい
1. Casdoor 管理画面（`admin` 組織）で Application を作成します。
2. [`.github/workflows/sync-client-secrets.yml`](.github/workflows/sync-client-secrets.yml) の **137〜146行目（`APPS` 一覧）** に1行追加します。
   - Render 等の OpenBao KV 管理アプリの場合: `アプリ名|kv|secrets/<app>/config|casdoor_client_secret`
   - Cloudflare Worker の場合: `アプリ名|cf|<Workerスクリプト名>|CASDOOR_CLIENT_SECRET`
3. Actions から **`Sync Casdoor client secrets`**（`mode: sync`, `only: <アプリ名>`）を実行すると、シークレットが自動登録されます。
   - ※Cloudflare Worker から Casdoor 公開口を呼ぶ場合は、Worker 側に `GATE_SIGNED_SECRET` も設定し、`gate-v1` 署名ヘッダーを付けて `/api/login/oauth/access_token` と `/.well-known/jwks` を呼ぶ実装にしてください。

### Q3. Go製ゲート（`*.go`）を修正してローカルでテストしたい
外部依存ゼロ（Go 標準ライブラリのみ）のため、Go 1.23+ があれば以下のコマンドで全テストを実行できます。
```bash
# 一時ディレクトリまたは go mod init 後にテスト実行
gofmt -d .
go vet ./...
go test -race -count=1 ./...
```

### Q4. 緊急時に公開口の IP 制限を一時解除（観察モードに切替）したい
1. Render ダッシュボード（`casdoor` サービス ＞ Environment）で **`GATE_MODE`** の値を `enforce` から **`observe`** に変更して保存します。
2. そのままでは再起動に失敗するため、**直ちに GitHub Actions から `Deploy casdoor secrets` を実行**してください（戻すときは `GATE_MODE=enforce` に戻して再度 `Deploy casdoor secrets` を実行）。

---

## 9. 【重要】コード解析で判明した運用上の落とし穴・注意事項

### ① 【超重要】`deploy-secrets.yml` は `main` への push では自動実行されず、既定 `wrap_ttl` が `60s` と短い
- **箇所**: [`.github/workflows/deploy-secrets.yml`](.github/workflows/deploy-secrets.yml) 3〜14行目
- **注意点1**: 他の Bot リポジトリと異なり、`on: push` トリガーがありません。`main` にコードをマージ・push しただけでは本番環境は更新されないため、**必ず手動で `Deploy casdoor secrets` を実行**してください。
- **注意点2**: 手動実行時の `wrap_ttl` の初期値が `"60s"` になっています。Go や Docker レイヤーの再ビルドが発生すると Render のビルド時間が60秒を超え、起動時の `bao unwrap` が期限切れで失敗します。**コード変更を伴うデプロイでは必ず `wrap_ttl` に `600s` を指定**してください（恒久対策として `deploy-secrets.yml` 13行目の `default: "60s"` を `"600s"` に変更しておくことを推奨します）。

### ② 【コメントと実装の齟齬】`render.yaml` 記載の「緊急時に `0.0.0.0/0` を許可リストに入れる方法」は実際には効かない
- **箇所**: [`render.yaml`](render.yaml) 33行目のコメント vs [`policy.go`](policy.go) 88〜95行目・143〜146行目
- **現象**: `render.yaml` のコメントには *「すぐに開けたいとき: Supabase の `gate.allow_cidrs` に、期限つきで `0.0.0.0/0` と `::/0` を入れる」* と書かれていますが、その後に実装された **`policy.go` の安全網 `acceptAllow()` が「IPv4 は `/16` 以上、IPv6 は `/32` 以上より広いCIDRを誤設定とみなして無視（`allow_too_broad`）」する仕様** になっています。
- **影響**: 緊急時に DB へ `0.0.0.0/0` や `::/0` を登録してもゲートは開放されません。全体開放が必要な緊急時は、[8章 Q4](#q4-緊急時に公開口の-ip-制限を一時解除観察モードに切替したい) の通り `GATE_MODE=observe` ＋ Actions 再デプロイを使用してください。

### ③ Render の `PORT=8000` と「Manual Deploy / Restart 禁止」の鉄則
- Render は初回に検出した公開ポート `8000` を記録しており、`PORT` を別番号に変えると「ポート変更検知 → コンテナ自動再起動」が発生します。
- Render がコンテナを自動再起動（または管理画面から手動 Restart）すると、1回使い切りの `OPENBAO_WRAPPED_TOKEN` と `NB_SETUP_KEY` が既に使用済みのため**必ず起動に失敗します**。`PORT=8000` は絶対に変更せず、再起動は常に GitHub Actions から行ってください。

### ④ 固定 NetBird ピアの再登録（`netbird-register.sh`）は本番サービスで実行厳禁
- 万一固定ピア鍵を作り直す場合、[`openbao/netbird-register.sh`](openbao/netbird-register.sh) はログに秘密鍵入りの `NB_CONFIG_B64` を出力したあと Casdoor を起動せず待機するワンショット用スクリプトです。安全装置として `OPENBAO_WRAPPED_TOKEN` が存在する本番サービス上ではエラー終了するようになっていますが、実行する際は必ず**使い捨ての別 Render サービス**を作成して実行し、値を OpenBao KV に格納したら即座にその使い捨てサービス（とログ）を削除してください。
