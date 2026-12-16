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

## デプロイのセットアップ

**1 回の `deploy` で 6 つの Worker を公開する。** GitHub Actions では、対象ゾーンを 1 つに絞った Cloudflare API トークンを `CLOUDFLARE_API_TOKEN` に登録すれば実行できる。アカウント ID とゾーン ID は自動取得する。D1、カスタムドメイン、署名鍵、テスト用パスワード、クライアント証明書はスクリプトが用意する。

### 1. Cloudflare の対象ゾーンを確認する

- Cloudflare で DNS を管理していて、ステータスが **Active** のゾーンを選ぶ。以下の例では `example.com` を使う。実際には自分のゾーン名に置き換える。
- Workers の [Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)、D1、[Cloudflare 管理 CA による mTLS](https://developers.cloudflare.com/ssl/client-certificates/enable-mtls/) が必要。初回は Worker 6 件、D1 6 件、ホスト名 10 件、[クライアント証明書](https://developers.cloudflare.com/ssl/client-certificates/create-a-client-certificate/) 30 枚を使用する。割り当て上限と料金を確認する。
- FAPI のホストには TLS 1.2 以上と許可した ECDHE + AES-GCM 暗号スイートを設定する。ホスト単位の設定には Advanced Certificate Manager が必要。既存のゾーン設定が要件を満たす場合も利用できる。どちらも使えないときは対象の Worker の処理をエラーで終了する。契約やゾーン全体の TLS 設定は自動変更しない。

### 2. Cloudflare で API トークンを作る

ここでは [ユーザー API トークンの作成画面](https://dash.cloudflare.com/profile/api-tokens/) を使う。Global API Key、アカウント ID、GitHub のトークンは使えない。

1. Cloudflare にログインし、**My Profile → API Tokens** を開く。新しい画面では **Settings → User settings → API credentials → API tokens** を開く。
2. **Create token** を選び、名前を `maronn-op-certification-deploy` などにする。**Start from scratch** を選ぶ。旧画面では **Create Custom Token → Get started** に相当する。
3. **Start with an Account policy** で次の Account の権限を設定し、同じトークンに Zone ポリシーを追加する。各ポリシーの **Include** では、対象のアカウントまたはゾーンを 1 件だけ選ぶ。旧画面では **Permissions** に権限を 1 行ずつ追加し、**Account Resources** と **Zone Resources** で対象を絞る。

| ポリシー | Include で選ぶリソース | 権限名 | アクセス | 用途 |
|---|---|---|---|---|
| Account | 対象のアカウント 1 件 | Workers Scripts | Edit | Worker の公開、シークレットとカスタムドメインの設定 |
| Account | 同じアカウント | D1 | Edit | データベースの作成、マイグレーション、試験データの登録 |
| Zone | 対象のゾーン 1 件（例 `example.com`） | Zone | Read | 有効なゾーンとアカウントの特定 |
| Zone | 同じゾーン | Workers Routes | Edit | Worker の公開先の設定 |
| Zone | 同じゾーン | SSL and Certificates | Edit | クライアント証明書の発行、mTLS のホスト関連付け、ホスト別 TLS 設定 |
| Zone | 同じゾーン | Zone Settings | Read | ホスト別の設定が使えない場合の既存 TLS 設定の確認 |

**SSL and Certificates** は **Zone** 側で選ぶ。カスタムドメイン用の DNS レコードは Cloudflare が作成する。既存レコードと競合していないか確認し、公開時に DNS の書き込み権限を求められた場合は、対象ゾーンに限って **Zone → DNS → Edit**（画面によっては **Write**）を追加する。

4. 必要に応じて有効期限を設定する。送信元 IP を制限する場合は、実行する GitHub Actions ランナーやローカル環境からの通信を許可する。
5. **Continue to summary** で対象と権限を確認し、**Create token** を選ぶ。表示されたトークンを全文コピーし、パスワード管理ツールなどに保存する。秘密値が表示されるのはこのときだけ。

Cloudflare の公式手順は [Create API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) と [API token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/) を参照。

### 3. GitHub Actions に登録する

リポジトリの **Settings → Secrets and variables → Actions → Secrets → New repository secret** を開く。[このリポジトリの設定画面](https://github.com/maronnjapan/maronn-openid-provider-app-for-op-certification/settings/secrets/actions) からも登録できる。

| 入力欄 | 入力する内容 |
|---|---|
| Name | `CLOUDFLARE_API_TOKEN` |
| Secret | Cloudflare が表示した文字列だけを 1 行で貼る。新形式の架空の例は `cfut_EXAMPLE_ONLY` |

**先頭に `Bearer ` や `CLOUDFLARE_API_TOKEN=` を付けず、引用符やバッククォートで囲まない。** `cfut_` などの接頭辞も含めて、発行された文字列をそのまま使う。[API 呼び出し側](scripts/lib/cloudflare.ts) が `Bearer` を付ける。**Add secret** で保存する。ワークフローの YAML や Worker の環境変数にトークンを書く必要はない。

GitHub CLI を使う場合は、次のコマンドの入力待ちで同じ文字列を貼り付ける。コマンドの引数にトークンを書かない。

```bash
gh secret set CLOUDFLARE_API_TOKEN --repo maronnjapan/maronn-openid-provider-app-for-op-certification
```

#### 初回デプロイ前に決める任意設定

| 名前 | GitHub Actions の登録先 | 値の例と使い方 |
|---|---|---|
| `OP_STATE_KEY` | Secrets → New repository secret | トークンの更新に備えるなら、初回に `openssl rand -hex 32` で生成した 64 桁の値を保存する。再デプロイでも同じ値を使う。 |
| `CLOUDFLARE_ZONE` | Variables → New repository variable | 複数の有効なゾーンが見える場合に `example.com` のようなゾーン名を指定する。`https://`、パス、ゾーン ID は付けない。 |
| `CONFORMANCE_SUITE_URL` | Variables → New repository variable | 既定は `https://www.certification.openid.net`。変更する場合は末尾のスラッシュを含まない HTTPS オリジンを指定して再デプロイする。 |

`OP_STATE_KEY` を省略すると、初回の API トークンが D1 内のバックアップの暗号化に使われる。トークンの更新方法は[鍵と試験データ](#鍵と試験データ)を参照。GitHub から保存済みの Secret の値を読み戻すことはできない。

### 4. GitHub Actions で公開する

1. [Actions → Cloudflare certification providers](https://github.com/maronnjapan/maronn-openid-provider-app-for-op-certification/actions/workflows/cloudflare.yml) で **Run workflow** を選ぶ。Secret の登録だけでは実行されない。
2. ブランチは `main`、操作は `deploy` を選び、**Run workflow** を押す。`rotate-oidc-key` は公開済みの `oidc` の署名鍵を切り替える操作。
3. 実行結果の **Summary → deploy (6 Workers)** で `oidc`、`logout`、`sp`、`jar`、`jarm`、`both` の全行が `OK` であることを確認する。各行に issuer、mTLS 用の別名、プラン数が表示される。

[ワークフロー](.github/workflows/cloudflare.yml) はトークン登録後の `main` への push でも自動公開する。PR とトークン未設定の push は、生成、型検査、テスト、6 アプリのローカル起動確認までを行う。**`dry-run (6 Workers)` だけが表示された場合、Cloudflare には公開されていない。** トークン未設定で手動の `deploy` を選ぶとエラーになる。

### ローカルから公開する場合

GitHub Actions を使うならこの手順は省略できる。Bash、Node.js 24.22.0 以降の 24 系、pnpm 11.25.0、Git、OpenSSL を用意し、リポジトリのルートで実行する。

```bash
pnpm install --frozen-lockfile
pnpm run deploy --dry-run
```

ローカル起動を確認したら、同じシェルで次を実行する。入力待ちになったらトークンの文字列だけを貼って Enter を押す。入力中のトークンは画面やシェル履歴に表示されない。

```bash
set +x
read -r -s -p 'Cloudflare API token > ' CLOUDFLARE_API_TOKEN
printf '\n'
export CLOUDFLARE_API_TOKEN

# 複数のゾーンが見える場合だけ設定する
# export CLOUDFLARE_ZONE='example.com'

# 試験環境を変更する場合だけ設定する
# export CONFORMANCE_SUITE_URL='https://suite.example.com'

# 初回に OP_STATE_KEY を設定した場合は同じ値を入力する
# read -r -s -p 'OP state key > ' OP_STATE_KEY
# printf '\n'
# export OP_STATE_KEY
```

必要に応じて、公開前に次の読み取り専用コマンドでユーザー API トークンの有効性を確認する。`"success": true` と `"status": "active"` が返れば有効。個別のゾーンや Worker への書き込み権限はこの確認には含まれない。

```bash
printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" |
  curl --fail --silent --show-error --header @- https://api.cloudflare.com/client/v4/user/tokens/verify
```

次のコマンドで 6 アプリを実際に公開する。

```bash
pnpm run deploy
```

[scripts/cloudflare.ts](scripts/cloudflare.ts) はプロセスの環境変数を読む。`.env` や `.dev.vars` に書くだけでは読み込まれない。別の CI やシークレット管理ツールから同名の環境変数を渡す場合は `read` の手順を省略できる。作業後は `unset CLOUDFLARE_API_TOKEN OP_STATE_KEY` でシェルから削除する。

### 公開できない場合

| 症状 | 確認すること |
|---|---|
| `CLOUDFLARE_API_TOKEN が必要です。` | Actions の **Secrets** に正しい名前で登録したか確認する。ローカルでは `export` したシェルで実行する。 |
| HTTP 401、403 | トークンの有効期限、貼り付け形式、IP 制限、エラーに表示された API の対象と権限を確認する。 |
| 有効なゾーンを一つだけ選べない | ゾーンが Active か、Zone → Zone → Read があるか、`CLOUDFLARE_ZONE` が正しいかを確認する。 |
| TLS 設定に失敗する | Zone → SSL and Certificates → Edit、Advanced Certificate Manager の利用可否、ゾーンの既存 TLS 設定を確認する。 |
| 保存済み設定を復号できない | 初回の `OP_STATE_KEY`、または初回に使ったトークンの文字列を `OP_STATE_KEY` に指定する。 |

## デプロイ処理と再実行

[対象の一覧](scripts/lib/profiles.ts) を生成とデプロイで共有する。管理 CA に関連付けるホスト名を一括で更新する API があるため、[各 Worker の処理](scripts/lib/deploy.ts) は順番に行う。個別に失敗した場合も残りを試み、最後に失敗した Worker の名前を表示してジョブを失敗にする。先に公開した Worker は稼働を続ける。トークンやゾーンの選択など、全体で共有する前提の確認に失敗した場合は公開を開始しない。

[scripts/cloudflare.ts](scripts/cloudflare.ts) がゾーンを検索し、各 Worker について次の処理を行う。

1. ゾーン ID から決定した名前で D1 を作成または再利用し、`cf d1 migrations apply` で未適用のマイグレーションを実行する。
   [0005](migrations/0005_par_and_dynamic_clients.sql) で PAR の要求を `pushed_authorization_requests` に、動的登録を `dynamically_registered_clients` に移す。旧テーブルにこの 2 種類以外の行があるときは、旧テーブルを削除する前に移行を止める。
2. 鍵や試験アカウントを作成または復元する。mTLS を使うクライアントは鍵と CSR を生成し、Cloudflare の API で署名してもらう。残存期間が 7 日を切った証明書はデプロイ時に更新する。
3. CLI の `registerClient` / `registerUser` で初期データを作り、D1 API のリクエスト本文に入れて登録する。SQL や鍵をコマンド引数に載せない。署名鍵と FAPI 用の DPoP nonce 秘密値は Worker Secrets に設定する。
4. [cloudflare.config.ts](cloudflare.config.ts) で `cf deploy --mode <worker>` の生成物とバインディングを選び、`maronn-<worker>-<ゾーン ID のハッシュ先頭 8 桁>.<ゾーン名>` に公開する。FAPI の 4 Worker は `mtls-` を先頭に付けた別名も作り、管理 CA に関連付ける。既存の別ホストの関連付けは維持する。workers.dev とプレビュー URL は無効にする。
5. Discovery の issuer と JWKS の署名鍵を確認する。全 FAPI ホストの mTLS 別名でイントロスペクションを呼び、登録済み証明書で成功し、別のクライアントの証明書で拒否されることを確かめる。`sp` では Client Credentials のトークンを取得し、`/accounts` が発行時と同じ証明書だけを受け付けることも確認する。伝播待ちがタイムアウトした場合は同じコマンドで再実行できる。

### 鍵と試験データ

新しい CI ランナーでも鍵やクライアントを再利用できるように、各 D1 の `certification_state` に [デプロイ用の認証情報](scripts/lib/credentials.ts) を 1 件だけ保存する。[credentialBackup](scripts/lib/cloudflare.ts) が保存時に暗号化し、読み出すときに復号する。HKDF-SHA-256 と AES-256-GCM を使い、アカウント、ゾーン、Worker ごとに鍵を分ける。API トークンと `OP_STATE_KEY` は Worker に渡さない。別の CI やローカルから同じゾーンへ同時にデプロイしない。

**API トークンを更新する場合**

- 初回に `OP_STATE_KEY` を登録した場合は、その値を維持して `CLOUDFLARE_API_TOKEN` だけを更新する。
- 初回はトークンだけを登録した場合、先に**初回のトークン文字列**を `OP_STATE_KEY` として保存し、次に `CLOUDFLARE_API_TOKEN` を新しい値に更新する。初回の文字列は復号に使うため、トークンとしては失効していてもよい。
- 初回に暗号化に使った値を失うと、保存済みの鍵や試験データを復元できない。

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

1. [generate.ts](scripts/generate.ts) が npm 公開版の `@maronn-openid-connect/cli@0.23.0` を使い、一時ディレクトリにプロファイルごとの Hono アプリを生成する。コマンドは `maronn-oidc generate hono --db sql` に [各プロファイルの引数](scripts/lib/profiles.ts) を加えたもの。実行時は `@maronn-openid-connect/core@0.14.0` を使う。
2. [customize.ts](scripts/lib/customize.ts) が生成済みのファイルにだけ変更を適用する。D1 の接続先と [Worker の起動コード](workers/) を組み込み、Web API の型を Workers に合わせる。インストールした CLI やテンプレートは変更しない。
3. PAR と動的登録には CLI が生成する SQL ストアをそのまま使う。`pushed_authorization_requests` と `dynamically_registered_clients` の定義は、D1 のマイグレーション結果と照合する。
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
