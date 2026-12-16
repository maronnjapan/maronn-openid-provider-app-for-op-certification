# Cloudflare Workers で動かす OpenID Provider 認定試験用アプリ

[OpenID Providers & Profiles](https://openid.net/certification/certified-openid-providers-profiles/) の 3rd Party-Init OP を除く 6 項目、[Logout Profiles](https://openid.net/certification/certified-openid-providers-for-logout-profiles/) の 4 項目、[FAPI 2.0 Security Profile Final / Message Signing Final](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) の 11 項目を対象とする。認定表の項目と試験プランは一対一ではなく、同一の OP 設定で受けられるプランは一つの Worker にまとめた。

| Worker | 試験対象 | 生成するプラン数 |
|---|---|---:|
| `oidc` | Basic、Implicit、Hybrid、Config、Dynamic、Form Post | 13 |
| `logout` | RP-Initiated、Session Management、Front-Channel、Back-Channel | 24 |
| `sp` | FAPI 2.0 Security Profile、OpenID Connect、Client Credentials | 12 |
| `jar` | Message Signing の JAR | 8 |
| `jarm` | Message Signing の JARM | 8 |
| `both` | Message Signing の JAR と JARM の併用 | 8 |

- Dynamic と各 Logout プランは `code`、`id_token`、`id_token token`、`code id_token`、`code token`、`code id_token token` に対応。Form Post は Basic、Implicit、Hybrid の 3 プランを使う。
- FAPI では認証方式の `tls_client_auth` / `private_key_jwt` とトークンの束縛方式の mTLS / DPoP を独立に選び、各組み合わせで OpenID Connect と OAuth を用意する。Client Credentials は OAuth の 4 通り。全 73 プランの定義は [plans.ts](scripts/lib/plans.ts) にある。
- 認定試験専用。動的登録を公開し、通常の OIDC と Logout で confidential client の PKCE 省略を許可する。OIDC では署名なし Request Object も許可する。実利用者の情報や業務用クライアントを登録しない。

## デプロイ

既に Cloudflare 上で有効な DNS ゾーンを一つ選べる **API トークン** を使う。Global API Key とメールアドレスの組み合わせは使わない。アカウント ID、ゾーン ID、D1 ID、署名鍵、クライアント証明書、テスト用パスワードの手入力は不要。

| 範囲 | トークンに必要なアクセス |
|---|---|
| 対象アカウント | Workers Scripts の編集、D1 の編集 |
| 対象ゾーン | Zone の読み取り、DNS と Workers Routes の編集、SSL and Certificates の編集（クライアント証明書発行、管理 CA とホストの関連付け、ホスト別 TLS 設定）、Zone Settings の読み取り |

ゾーンの契約に Workers カスタムドメイン、D1、Cloudflare 管理 CA の mTLS が必要。6 Workers、6 D1、10 ホスト名、初回 30 枚のクライアント証明書を使用する。FAPI 用ホストには TLS 1.2 以上と許可した ECDHE + AES-GCM 暗号スイートを設定する。ホスト単位の設定には Advanced Certificate Manager が必要。ゾーンの既存設定で要件を満たす場合も利用できる。条件を満たせない場合は停止し、ゾーン全体の TLS 設定や契約は変更しない。サービスの利用には料金が発生し得る。

### GitHub Actions

**1 回の `deploy` で上の 6 アプリすべてを別々の Worker として公開する。** 各 Worker は固有の issuer と D1 を持つ。試験ごとに同じ Worker を設定し直す必要はない。

1. リポジトリの Actions secret に `CLOUDFLARE_API_TOKEN` を登録する。
2. `main` への push または [Actions](.github/workflows/cloudflare.yml) の Run workflow で、既定ブランチの `deploy` を実行する。
3. 実行結果の Summary にある `deploy (6 Workers)` で、各アプリの issuer、mTLS 別名、プラン数、公開後の動作確認結果を見る。

[対象の一覧](scripts/lib/profiles.ts) を生成とデプロイで共有する。管理 CA に関連付けるホスト名を一括で更新する API があるため、[各 Worker の処理](scripts/lib/deploy.ts) は順番に行う。個別に失敗した場合も残りを試み、最後に失敗した Worker の名前を表示してジョブを失敗にする。先に公開した Worker は稼働を続ける。トークンやゾーンの選択など、全体で共有する前提の確認に失敗した場合は公開を開始しない。

PR とトークン未設定の push では、生成、型検査、テスト、6 アプリのローカル起動確認までを行う。Summary の `dry-run` はローカルでの結果を示す。`rotate-oidc-key` は鍵の切り替え専用で、公開対象は `oidc` のみ。

### ローカルから同じ全構成をデプロイ

Node.js 24.22.0 以降の 24 系、pnpm 11.25.0、Git、OpenSSL を使う。トークンはあらかじめ環境変数に渡す。以下は対話入力を要求しない。

```sh
pnpm install --frozen-lockfile
pnpm run deploy
```

[scripts/cloudflare.ts](scripts/cloudflare.ts) がゾーンを検索し、各 Worker について次の処理を行う。

1. ゾーン ID から決定した名前で D1 を作成または再利用し、`cf d1 migrations apply` で未適用のマイグレーションを実行する。
   [0005](migrations/0005_par_and_dynamic_clients.sql) で PAR の要求を `pushed_authorization_requests` に、動的登録を `dynamically_registered_clients` に移す。旧テーブルにこの 2 種類以外の行があるときは、旧テーブルを削除する前に移行を止める。
2. 鍵や試験アカウントを作成または復元する。mTLS を使うクライアントは鍵と CSR を生成し、Cloudflare の API で署名してもらう。残存期間が 7 日を切った証明書はデプロイ時に更新する。
3. CLI の `registerClient` / `registerUser` で初期データを作り、D1 API のリクエスト本文に入れて登録する。SQL や鍵をコマンド引数に載せない。署名鍵と FAPI 用の DPoP nonce 秘密値は Worker Secrets に設定する。
4. [cloudflare.config.ts](cloudflare.config.ts) で `cf deploy --mode <worker>` の生成物とバインディングを選び、`maronn-<worker>-<ゾーン ID のハッシュ先頭 8 桁>.<ゾーン名>` に公開する。FAPI の 4 Worker は `mtls-` を先頭に付けた別名も作り、管理 CA に関連付ける。既存の別ホストの関連付けは維持する。workers.dev とプレビュー URL は無効にする。
5. Discovery の issuer と JWKS の署名鍵を確認する。全 FAPI ホストの mTLS 別名でイントロスペクションを呼び、登録済み証明書で成功し、別のクライアントの証明書で拒否されることを確かめる。`sp` では Client Credentials のトークンを取得し、`/accounts` が発行時と同じ証明書だけを受け付けることも確認する。伝播待ちがタイムアウトした場合は同じコマンドで再実行できる。

| 任意の設定 | 用途 |
|---|---|
| `CLOUDFLARE_ZONE` | トークンから複数の有効ゾーンが見えるときに使う DNS ゾーン名。Actions では variable に設定する。 |
| `CONFORMANCE_SUITE_URL` | 既定は `https://www.certification.openid.net`。別の試験環境を使う場合は末尾のスラッシュを含まない HTTPS オリジンを指定する。変更時は再デプロイする。Actions では variable に設定する。 |
| `OP_STATE_KEY` | 初回からトークンとは別に暗号化鍵を管理するときの十分に長いランダム値。Actions では secret に設定する。 |

### 鍵と試験データ

新しい CI ランナーでも鍵やクライアントを再利用できるように、各 D1 の `certification_state` に [デプロイ用の認証情報](scripts/lib/credentials.ts) を 1 件だけ保存する。[credentialBackup](scripts/lib/cloudflare.ts) が保存時に暗号化し、読み出すときに復号する。HKDF-SHA-256 と AES-256-GCM を使い、アカウント、ゾーン、Worker ごとに鍵を分ける。既定の鍵素材は API トークン。トークンは Worker へ渡さない。**トークンを更新するときは、以前の鍵素材を保持すること。** 初回がトークンのみなら、新しいトークンとともに初回のトークン文字列を `OP_STATE_KEY` に設定すると復元できる。鍵素材を失うと復元できない。別の CI やローカルから同じゾーンへ同時にデプロイしない。

## Conformance Suite で使う

ローカルのデプロイ時は `.deploy/plans/` に設定が生成される。CI でデプロイした場合は同じトークンと任意設定を環境変数に渡し、インストール後に次を実行するとリモートの設定を変更せずに再取得できる。

```sh
pnpm run plans
```

各 Worker のディレクトリには次のファイルがある。

- `index.json` にプラン名、variant、公式 runner 用の引数 `runner` と設定ファイル名 `file` を収録。
- `<alias>.json` は該当プランに読み込む設定。コールバックとログアウト URL は alias を含めて登録済みなので変更しない。
- `users.json` に `test-user` と認可拒否用の `deny-user` のパスワードを収録。拒否試験では未同意の `deny-user` でログインし、Deny を選ぶ。

設定には試験クライアントの秘密鍵やシークレットが入る。`.deploy/` は Git の管理対象外で、CI が公開する artifact にも含めない。試験環境の指定以外の場所にアップロードしない。

Dynamic OP の `oidcc-server-rotate-keys` が鍵の切り替えを要求したら、Actions の `rotate-oidc-key` または `pnpm run deploy --rotate-oidc-key` を実行する。新しい鍵で署名し、前の公開鍵は JWKS に残す。FAPI で認可完了前の PAR 再表示を確かめるときは、1 回目はログインせずに 2 回目で認可する。再ログイン画面、エラー画面、ログアウト確認画面などの提出はスイートの指示に従う。認定申請と審査は別途必要になる。

## CLI による生成とアプリ側の変更

1. [generate.ts](scripts/generate.ts) が npm 公開版の `@maronn-openid-connect/cli@0.22.0` を使い、一時ディレクトリにプロファイルごとの Hono アプリを生成する。コマンドは `maronn-oidc generate hono --db sql` に [各プロファイルの引数](scripts/lib/profiles.ts) を加えたもの。実行時は `@maronn-openid-connect/core@0.14.0` を使う。
2. [customize.ts](scripts/lib/customize.ts) が生成済みのファイルにだけ変更を適用する。D1 の接続先と [Worker の起動コード](workers/) を組み込み、Web API の型を Workers に合わせる。インストールした CLI やテンプレートは変更しない。
3. [PR #322](https://github.com/maronnjapan/maronn-openid-connect/pull/322) の SQL 永続化は、公開版に入るまで [sql.patch](patches/sql.patch)、[sql-registration.patch](patches/sql-registration.patch)、[sql-par.patch](patches/sql-par.patch) で補う。CLI を更新するときは、取り込まれた差分を外す。差分の適用に失敗したら生成を中止する。
4. FAPI では、生成した `mtlsRequestOf` と `readClientCertificate` を[認定アプリの実装](src/mtls.ts) に差し替え、[静的クライアントの主体 DN 照合](patches/static-subject-dn.patch) を追加する。`GET /accounts` は生成されたトークンストア、DPoP、証明書束縛の検査を使う。
5. 変更が完了したアプリを `generated/<worker>/` に配置する。CI では `pnpm run generate` を明示的に実行し、通常のローカルインストールでは `postinstall` から同じ処理を呼び出す。再生成で上書きされるため、修正は生成スクリプトや差し替え元に加える。

TLS 終端、証明書チェーンと失効の検証は Cloudflare に任せる。アプリは `request.cf.tlsClientAuth` に提示・検証成功・未失効のフラグ、主体 DN、SHA-256 指紋がそろった場合だけ、その値を登録クライアントとトークンの照合に使う。外部の `Client-Cert` や転送ヘッダーを信頼しない。証明書の発行時には OpenSSL で鍵と CSR を作成し、発行された証明書から登録用の主体 DN を読み取る。

## ビルドと検証

[Cloudflare CLI の CI 手順](https://developers.cloudflare.com/cf/ci/) に沿って、6 アプリのデプロイには `cf@1.1.0` を使う。[cf のビルド仕様](https://developers.cloudflare.com/cf/projects/) に従い、バンドルは Wrangler に委ねる。対象の D1 ID とホスト名はスクリプトが `.deploy/targets/` に書き込み、秘密値は一時ファイル経由で渡す。

```sh
pnpm run generate
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
```

`--dry-run` はクラウドの認証情報を必要とせず、仮のホスト名と秘密値で各バンドルを検証する。[ローカル起動試験](scripts/lib/smoke.ts) では各アプリ専用の一時 D1 に `cf d1 migrations apply --local` を 2 回実行し、各マイグレーションが 1 度だけ適用されたことを確認する。同じ D1 を使って各ビルドを Miniflare 上で起動し、試験データを登録して公開時と同じ確認を行う。ここでの TLS 検証結果は模擬値を使う。

ローカルで単体の OIDC Worker を起動する場合は `pnpm run setup:local` の後に `pnpm run dev` を実行する。従来の単体用 `pnpm run deploy:basic` と `pnpm run destroy` は `wrangler.jsonc` の構成専用で、上記の 6 Worker は対象外。

[公式スイートによるローカル試験記録](docs/conformance.md) には実行環境、確認したモジュール、未確認の範囲を記載した。
