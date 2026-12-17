# Cloudflare Workers で動かす OpenID Provider 認定試験用アプリ

[OpenID Providers & Profiles](https://openid.net/certification/certified-openid-providers-profiles/) の 3rd Party-Init OP を除く 6 項目、[Logout Profiles](https://openid.net/certification/certified-openid-providers-for-logout-profiles/) の 4 項目、[FAPI 2.0 Security Profile Final / Message Signing Final](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) の 11 項目を対象とする。認定表の項目と試験プランは一対一ではなく、同一の OP 設定で受けられるプランは一つの Worker にまとめた。

| アプリ | 試験対象 | プラン数 | ローカルポート |
|---|---|---:|---:|
| [`oidc`](apps/oidc/) | Basic、Implicit、Hybrid、Config、Dynamic、Form Post | 13 | 8787 |
| [`logout`](apps/logout/) | RP-Initiated、Session Management、Front-Channel、Back-Channel | 24 | 8788 |
| [`sp`](apps/sp/) | FAPI 2.0 Security Profile、OpenID Connect、Client Credentials | 12 | 8789 |
| [`jar`](apps/jar/) | Message Signing の JAR | 8 | 8790 |
| [`jarm`](apps/jarm/) | Message Signing の JARM | 8 | 8791 |
| [`both`](apps/both/) | Message Signing の JAR と JARM の併用 | 8 | 8792 |

- Dynamic と各 Logout プランは `code`、`id_token`、`id_token token`、`code id_token`、`code token`、`code id_token token` に対応。Form Post は Basic、Implicit、Hybrid の 3 プランを使う。
- FAPI では認証方式の `tls_client_auth` / `private_key_jwt` とトークンの束縛方式の mTLS / DPoP を独立に選び、各組み合わせで OpenID Connect と OAuth を用意する。Client Credentials は OAuth の 4 通り。全 73 プランの定義は [plans.ts](scripts/lib/plans.ts) にある。
- 認定試験専用。動的登録を公開し、通常の OIDC と Logout で confidential client の PKCE 省略を許可する。OIDC では署名なし Request Object も許可する。実利用者の情報や業務用クライアントを登録しない。

**認定担当者向け**　上表の Worker 名から、実際にバンドルする各アプリのソースを参照できる。[コミットの取得、ローカル試験、CLI からの再現手順](docs/reproduce.md)には、生成時の引数と生成後に加えた変更を記載した。インストール時や CI でのアプリ再生成は行わない。

## アプリを単独で起動する

[apps/](apps/) 内の各フォルダが独立したアプリになっている。使いたいフォルダだけを取り出しても起動できる。Node.js 24.22.0 と pnpm 11.25.0 を用意する。以下は `sp` の例。

```bash
cd apps/sp
pnpm install --frozen-lockfile
pnpm run dev
```

別のターミナルから `curl -fsS http://127.0.0.1:8789/.well-known/openid-configuration` を実行し、`issuer` を確認する。各アプリの起動ポートは上表のとおり。フォルダだけをコピーした場合はその中で `pnpm install` から実行する。リポジトリ直下でのインストールや CLI の実行、Cloudflare のアカウントは不要。

- [worker.ts](apps/sp/worker.ts) が公開時にも使う起動コード。[src/](apps/sp/src/) 内に CLI で作成した OP があり、[cloudflare.ts](apps/sp/cloudflare.ts) が D1 に接続し、[signing-key.ts](apps/sp/signing-key.ts) が署名鍵を読み込む。
- [local.ts](apps/sp/local.ts) が各アプリ専用のローカル D1、開発用ユーザー、`local-client` と鍵を準備する。各フォルダの README にログイン方法やクライアント設定を記載した。`.dev.vars` と `.wrangler/` は共有しない。
- FAPI は各フォルダの [mtls.ts](apps/sp/mtls.ts) が Cloudflare の検証済み情報を受け取る。ローカルの HTTP 接続では証明書検証を模擬しない。認定用の mTLS は公開後に確認する。

以下の設定と一括デプロイのコマンドはリポジトリ直下で実行する。

## デプロイのセットアップ

**1 回の `deploy` で 6 つの Worker を公開する。** GitHub Actions では、対象ゾーンを 1 つに絞った Cloudflare API トークンを `CLOUDFLARE_API_TOKEN` に登録する。アカウント ID とゾーン ID は自動取得する。D1、カスタムドメイン、署名鍵、テスト用パスワード、クライアント証明書はスクリプトが用意する。

### 1. Cloudflare の対象ゾーンを確認する

- Cloudflare で DNS を管理していて、ステータスが **Active** のゾーンを選ぶ。以下の例では `example.com` を使う。実際には自分のゾーン名に置き換える。
- Workers の [Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)、D1、[Cloudflare 管理 CA による mTLS](https://developers.cloudflare.com/ssl/client-certificates/enable-mtls/) が必要。初回は Worker 6 件、D1 6 件、ホスト名 10 件、[クライアント証明書](https://developers.cloudflare.com/ssl/client-certificates/create-a-client-certificate/) 30 枚を使用する。割り当て上限と料金を確認する。
- **有料の Advanced Certificate Manager（ACM）は不要。** [TLS と mTLS の設定](#tls-と-mtls-の設定)を確認する。試験専用ゾーンなら、初回の `deploy` でゾーン全体を TLS 1.3 専用に設定できる。既存サイトと共有している場合は、TLS 1.2 までのクライアントが接続できなくなる点に注意する。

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
| Zone | 同じゾーン | SSL and Certificates | Edit | クライアント証明書の発行と mTLS のホスト関連付け |
| Zone | 同じゾーン | Zone Settings | 通常は Read、初回に TLS を変更する場合のみ Edit | ゾーン全体の TLS 設定の確認と、明示的に指定した場合の TLS 1.3 専用化 |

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
2. ブランチは `main`、操作は `deploy` を選ぶ。`tls13_zone` は通常空欄。初回にゾーン全体を TLS 1.3 専用に変更する場合だけ[手順](#追加契約なしで-tls-13-を使う)に従ってゾーン名を入力し、**Run workflow** を押す。`rotate-oidc-key` は公開済みの `oidc` の署名鍵を切り替える操作。
3. 実行結果の **Summary → deploy (6 Workers)** で `oidc`、`logout`、`sp`、`jar`、`jarm`、`both` の全行が `OK` であることを確認する。各行に issuer、mTLS 用の別名、プラン数が表示される。

[ワークフロー](.github/workflows/cloudflare.yml) はトークン登録後の `main` への push でも自動公開する。PR とトークン未設定の push は、型検査、テスト、コミット済み 6 アプリのローカル起動確認までを行う。**`dry-run (6 Workers)` だけが表示された場合、Cloudflare には公開されていない。** トークン未設定で手動の `deploy` を選ぶとエラーになる。

### ローカルから公開する場合

GitHub Actions を使うならこの手順は省略できる。Bash、Node.js 24.22.0 以降の 24 系、pnpm 11.25.0、Git、OpenSSL を用意し、リポジトリのルートで実行する。

```bash
pnpm install --frozen-lockfile --ignore-scripts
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
| FAPI の TLS 設定に失敗する | [公開前の TLS 判定とエラーの確認](#公開前の-tls-判定とエラーの確認)を参照する。確認に失敗した実行では Worker の公開を開始しない。過去の公開分はそのまま残る。 |
| mTLS の動作確認に失敗する | [サーバー証明書と mTLS の対象](#公開後にサーバー証明書と-mtls-を確認する)を確認する。DNS や証明書の反映待ちなら、反映後に再度 `deploy` する。 |
| 保存済み設定を復号できない | 初回の `OP_STATE_KEY`、または初回に使ったトークンの文字列を `OP_STATE_KEY` に指定する。 |

## TLS と mTLS の設定

**この構成で Advanced Certificate Manager（ACM）を購入する必要はない。** [ACM は有料オプション](https://developers.cloudflare.com/ssl/edge-certificates/advanced-certificate-manager/)で、ホスト別の最低 TLS バージョンや暗号スイートを設定できる。このプロジェクトでは、Free プランでも使える[ゾーン単位の最低 TLS バージョン](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/)を利用する。ACM の購入、ホスト別 TLS 設定 API、暗号スイートの変更は行わない。ドメインの取得・更新や Workers、D1 等の利用料は各契約と使用量による。

[FAPI 2.0 Security Profile Final §5.2](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.2) は TLS 1.2 以上を要求し、TLS 1.2 を提供する場合は暗号スイートにも制約を設けている。**TLS 1.3 専用で試験できる。** 公式 Conformance Suite も [TLS 1.3 での接続](https://gitlab.com/openid/conformance-suite/-/blob/master/src/main/java/net/openid/conformance/condition/common/EnsureTLS12OrLater.java)を認め、[TLS 1.2 を受け付けない場合は TLS 1.2 の暗号スイート検査を対象外](https://gitlab.com/openid/conformance-suite/-/blob/master/src/main/java/net/openid/conformance/condition/common/AbstractCheckInsecureCiphers.java)とする。これだけで認定試験全体の合格が確定するわけではない。

### 追加契約なしで TLS 1.3 を使う

**最低バージョンの変更は同じゾーンで Cloudflare が TLS を終端する他のサイトにも及ぶ。** 古い端末や TLS 1.2 までの API クライアントは接続できなくなる。[主要ブラウザーの対応状況](https://caniuse.com/tls1-3)に加え、既存の連携先も確認する。変更範囲を認定用サイトに限りたい場合は、試験専用のゾーンを使う。

| 現在の状態 | 実行する操作 |
|---|---|
| すでに最低 TLS 1.3、かつ TLS 1.3 が有効 | `tls13_zone` を空欄にして `deploy`。TLS 設定の読み取りだけでよい |
| ゾーン全体を TLS 1.3 専用にしてよい | 下記の方法 A または B で一度だけ設定する |
| TLS 1.2 を残す必要がある | 既存設定が下記の暗号スイート条件を満たすか確認する。満たせない場合は別の試験専用ゾーンを使う |

#### 方法 A　GitHub Actions から設定と公開を一度に行う

1. 対象ゾーンだけに **Zone → Zone Settings → Edit** を付ける。既存のトークンは **My Profile → API Tokens → 対象トークン → Edit** から権限を編集できる。ローテーションする場合は先に[暗号化に使った値を確保する](#鍵と試験データ)。
2. **Actions → Cloudflare certification providers → Run workflow** で `main` と `deploy` を選ぶ。`tls13_zone` にゾーン名だけを入力する。例えば `example.com`。この入力は**ゾーン全体を TLS 1.3 専用にする承認**を意味する。公開先の選択は API トークンの範囲と `CLOUDFLARE_ZONE` で行い、入力が選択済みのゾーン名と完全一致しなければ停止する。
3. **Run workflow** を押す。スクリプトは変更前の値をログに残す。`tls_1_3` が `off` なら `on` にして再取得し、有効化を確認してから `min_tls_version` を `1.3` に変更して再取得する。すでに設定済みの値は書き換えない。設定確認後、同じ実行で 6 件を公開する。
4. 初回設定後は **Zone Settings → Read** に戻せる。以後の手動実行では `tls13_zone` を空欄にする。通常の `main` への push ではゾーンの TLS 設定を書き換えない。

ローカルで同じ変更を許可する場合は、[トークンを設定したシェル](#ローカルから公開する場合)で `pnpm run deploy --tls13-zone example.com` を実行する。`--dry-run`、`--plans`、`--rotate-oidc-key` とは併用できない。

#### 方法 B　Cloudflare の画面で設定してから公開する

1. 対象ゾーンで **SSL/TLS → [Edge Certificates](https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/edge-certificates)** を開く。ここでの設定はブラウザーや Conformance Suite から Cloudflare までの TLS に適用される。オリジン向けの暗号化モードの変更や Origin CA 証明書の発行は不要。
2. 変更前の値を控える。**[TLS 1.3](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/tls-13/)** を **On** にし、**Minimum TLS Version** で **TLS 1.3** を選ぶ。On にするだけでは古い TLS も引き続き使える。
3. `tls13_zone` を空欄にして `deploy` する。この方法は **Zone Settings → Read** で使える。

どちらの方法でも設定はゾーンに残る。後続の公開で失敗しても自動では元に戻らない。既存サイトへの影響があれば、同じ画面で最低バージョンを先に元の値に戻し、必要に応じて TLS 1.3 の有効化設定も戻す。FAPI が要求する設定を満たすまで認定試験を中断する。

### 公開前の TLS 判定とエラーの確認

[ensureFapiTls](scripts/lib/cloudflare.ts) は D1 の作成、証明書の発行、Worker の公開を始める前にゾーンを 1 回検査する。TLS 1.3 専用のほか、既存の最低バージョンが `1.2` で `ciphers` が空でなく、全項目が次の 4 種類に含まれる場合も続行する。

```text
ECDHE-ECDSA-AES128-GCM-SHA256
ECDHE-RSA-AES128-GCM-SHA256
ECDHE-ECDSA-AES256-GCM-SHA384
ECDHE-RSA-AES256-GCM-SHA384
```

- `min_tls_version` が `1.0` / `1.1` の場合や、`1.2` でも `ciphers` が空または対象外の暗号を含む場合は、方法 A または B を検討する。Worker が HTTP リクエストを受け取る時点では TLS の交渉は終了しているため、アプリ内での拒否では代替できない。
- 旧版で `PUT /zones/…/hostnames/settings/min_tls_version/… HTTP 401 (1450)` が出た場合は、最新の `main` で実行する。現在の手順ではこの API を使わない。
- `PATCH /zones/…/settings/…` が 401 / 403 になる場合は、対象ゾーンの **Zone Settings → Edit** を確認する。権限を追加できない場合は方法 B を使う。`GET` で失敗する場合は **Zone Settings → Read** とトークンの対象ゾーンを確認する。

<details>
<summary>Bash・curl・jq でゾーンの設定値を確認する（任意）</summary>

`example.com` を対象のゾーン名に置き換える。入力するのはデプロイに使う API トークンの文字列だけ。ゾーン ID は自動取得する。

```bash
(
  set +x
  set -eo pipefail
  ZONE='example.com'
  read -r -s -p 'Cloudflare API token > ' token
  printf '\n'
  read_cloudflare() {
    printf 'Authorization: Bearer %s\n' "$token" |
      curl --fail --silent --show-error --header @- "https://api.cloudflare.com/client/v4/$1"
  }
  zone_id=$(read_cloudflare "zones?status=active&name=$ZONE" |
    jq -er 'if .success and (.result | length) == 1 then .result[0].id else error("Check zone name and Zone Read") end')
  for setting in min_tls_version tls_1_3 ciphers; do
    read_cloudflare "zones/$zone_id/settings/$setting" | jq -e '.result | {id, value}'
  done
)
```

</details>

設定を確認・修正したら **Actions → Cloudflare certification providers → Run workflow → main → deploy** を実行する。**Summary → deploy (6 Workers)** で全行が `OK` になったことを確認してから、認定試験に進む。

### 公開後にサーバー証明書と mTLS を確認する

GitHub Actions の **Summary → deploy (6 Workers)** に表示されたホスト名を使う。以下の `a1b2c3d4` は自動生成される値の例。サーバー証明書とクライアント証明書を GitHub Secrets に手動登録する作業はない。

| 対象 | ホスト名の例 | TLS 設定 | クライアント証明書の提示 |
|---|---|---|---|
| `oidc`、`logout` | `maronn-oidc-a1b2c3d4.example.com` | ゾーンの既存設定 | 求めない |
| `sp`、`jar`、`jarm`、`both` の通常ホスト | `maronn-sp-a1b2c3d4.example.com` | ゾーンの既存設定 | 求めない |
| 同じ 4 Worker の mTLS 用ホスト | `mtls-maronn-sp-a1b2c3d4.example.com` | ゾーンの既存設定 | Cloudflare が要求・検証する |

1. **サーバー証明書** — **Workers & Pages → 対象 Worker → Settings → Domains & Routes** で Custom Domain を確認する。ゾーンの **SSL/TLS → Edge Certificates** で対象ホストをカバーする証明書が **Active** になるのを待つ。
2. **mTLS の対象** — **SSL/TLS → [Client Certificates](https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/client-certificates) → Hosts → Edit** を開く。このアプリ用に `mtls-` で始まる 4 件だけが追加されたことを確認する。通常ホストも追加すると、ログイン時にブラウザーが証明書の選択を求めることがある。既存の他サービスのホストは削除しない。
3. **試験用クライアント証明書** — スクリプトが鍵と署名要求（CSR）を生成し、[Cloudflare 管理 CA](https://developers.cloudflare.com/ssl/client-certificates/enable-mtls/) から有効期間 365 日の証明書を取得する。Conformance Suite には[生成したプラン設定](#conformance-suite-で使う)の `mtls` / `mtls2` で渡す。ブラウザーへのインポートは不要。残り 7 日未満の証明書は次の `deploy` で更新されるので、更新後はプラン設定を再取得する。

ホストの関連付けだけでは、証明書のない通信をすべて遮断する WAF ルールは作成されない。[Worker](apps/sp/mtls.ts) は Cloudflare が `request.cf.tlsClientAuth` に設定した検証結果を使う。証明書が提示済み・検証成功・失効なしの場合に限り、登録情報やトークンとの照合に Subject DN と SHA-256 フィンガープリントを使う。証明書を転送する HTTP ヘッダーの設定は不要。

### 接続を確認する

TLS 1.3 専用のゾーンでは、公開時に [verify.ts](scripts/lib/verify.ts) が通常ホスト 6 件と mTLS 用ホスト 4 件に接続する。サーバー証明書を検証して TLS 1.3 で接続でき、かつ TLS 1.2 の接続を TLS 層で拒否した場合に、ログに `TLS 1.3 accepted and TLS 1.2 rejected` とホスト名が表示される。タイムアウトや名前解決の失敗は拒否の証拠にしない。端末や社内ネットワークのプロキシが TLS を終端する環境では、接続先がそのプロキシになる点に注意する。

`curl`、`jq`、OpenSSL のある環境で、次の `HOST` を `sp` の issuer のホスト名（`https://` と末尾の `/` を除く）に置き換えて実行する。API トークンやクライアント証明書は不要。

```bash
HOST='maronn-sp-a1b2c3d4.example.com'
curl -fsS "https://$HOST/.well-known/openid-configuration" | jq '{issuer, mtls_endpoint_aliases}'
openssl s_client -connect "$HOST:443" -servername "$HOST" \
  -verify_hostname "$HOST" -verify_return_error -tls1_3 -brief </dev/null
```

- Discovery の `issuer` は通常ホスト、`mtls_endpoint_aliases` の `token_endpoint` と `introspection_endpoint` は `mtls-` 付きのホストを指す。mTLS 用ホストに Discovery や `/authorize` を要求すると `404` になる。
- TLS 1.3 専用の場合は `Verification: OK` と `TLSv1.3` を確認する。`-tls1_3` を `-tls1_2` に変えると、TLS の交渉時点で拒否されるのが正常。TLS 1.2 を残す場合は、上記の暗号スイートのいずれかが選択されることを確認する。ホスト別の設定が以前からある場合は、通常ホストと mTLS 用ホストの両方で実際の接続を確認する。
- mTLS の合否は `deploy` の[自動検証](scripts/lib/verify.ts)で確認する。FAPI の各 `/introspect` に未知のトークンを送り、登録済みの証明書なら `{"active":false}`、同じクライアント ID に別の証明書を使うと `401` になることを検証する。`dry-run` では実際の Cloudflare の証明書や TLS 設定は確認できない。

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

[認定試験に使う 6 アプリの再現手順](docs/reproduce.md)に、`@maronn-openid-connect/cli@0.23.0` の引数と [customize.ts](scripts/lib/customize.ts) の適用内容をまとめた。`pnpm run generate:check` は一時ディレクトリに再生成し、各 `apps/<アプリ名>/src/` と比較する。`pnpm run generate sp` のように指定すれば、対象アプリの `src/` だけを更新できる。`worker.ts` や `local.ts` は上書きしない。

TLS 終端、証明書チェーンと失効の検証は Cloudflare に任せる。アプリは `request.cf.tlsClientAuth` に提示・検証成功・未失効のフラグ、主体 DN、SHA-256 指紋がそろった場合だけ、その値を登録クライアントとトークンの照合に使う。外部の `Client-Cert` や転送ヘッダーを信頼しない。証明書の発行時には OpenSSL で鍵と CSR を作成し、発行された証明書から登録用の主体 DN を読み取る。

## ビルドと検証

[Cloudflare CLI の CI 手順](https://developers.cloudflare.com/cf/ci/) に沿って、6 アプリのデプロイには `cf@1.1.0` を使う。[cf のビルド仕様](https://developers.cloudflare.com/cf/projects/) に従い、バンドルは Wrangler に委ねる。対象の D1 ID とホスト名はスクリプトが `.deploy/targets/` に書き込み、秘密値は一時ファイル経由で渡す。

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
```

`--dry-run` はクラウドの認証情報を必要とせず、仮のホスト名と秘密値で各バンドルを検証する。[ローカル起動試験](scripts/lib/smoke.ts) では各アプリ専用の一時 D1 に `cf d1 migrations apply --local` を 2 回実行し、各マイグレーションが 1 度だけ適用されたことを確認する。同じ D1 を使って各ビルドを Miniflare 上で起動し、試験データを登録して公開時と同じ確認を行う。ここでの TLS 検証結果は模擬値を使う。

リポジトリ直下に残している従来の OIDC 用 `pnpm run setup:local`、`pnpm run dev`、`pnpm run deploy:basic` と `pnpm run destroy` は `wrangler.jsonc` の構成専用で、上記の 6 Worker は対象外。

[公式スイートによるローカル試験記録](docs/conformance.md) には実行環境、確認したモジュール、未確認の範囲を記載した。
