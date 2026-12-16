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

リポジトリの Actions secret に `CLOUDFLARE_API_TOKEN` を登録する。[ワークフロー](.github/workflows/cloudflare.yml) は既定ブランチが `main` の場合、そのブランチへの push で検証とデプロイを行う。既定ブランチから Run workflow の `deploy` でも実行できる。PR およびトークン未設定の push では生成、型検査、テスト、6 Worker の Wrangler ドライランまでを行う。

### ローカルから同じ全構成をデプロイ

Node.js 24、pnpm 11.25.0、OpenSSL を使う。トークンはあらかじめ環境変数に渡す。以下は対話入力を要求しない。

```sh
pnpm install --frozen-lockfile
pnpm run deploy
```

[scripts/cloudflare.ts](scripts/cloudflare.ts) がゾーンを検索し、各 Worker について次の処理を行う。

1. ゾーン ID から決定した名前で D1 を作成または再利用し、未適用のマイグレーションを実行する。
2. 鍵や試験アカウントを作成または復元する。mTLS を使うクライアントは鍵と CSR を生成し、Cloudflare の API で署名してもらう。残存期間が 7 日を切った証明書はデプロイ時に更新する。
3. CLI の `registerClient` / `registerUser` で初期データを作り、D1 へ登録する。署名鍵と FAPI 用の DPoP nonce 秘密値は Worker Secrets に設定する。
4. `maronn-<worker>-<ゾーン ID のハッシュ先頭 8 桁>.<ゾーン名>` に公開する。FAPI の 4 Worker は `mtls-` を先頭に付けた別名も作り、管理 CA に関連付ける。既存の別ホストの関連付けは維持する。workers.dev とプレビュー URL は無効にする。
5. Discovery の issuer と JWKS の署名鍵を確認する。全 FAPI ホストの mTLS 別名でイントロスペクションを呼び、登録済み証明書で成功し、別のクライアントの証明書で拒否されることを確かめる。`sp` では Client Credentials のトークンを取得し、`/accounts` が発行時と同じ証明書だけを受け付けることも確認する。伝播待ちがタイムアウトした場合は同じコマンドで再実行できる。

| 任意の設定 | 用途 |
|---|---|
| `CLOUDFLARE_ZONE` | トークンから複数の有効ゾーンが見えるときに使う DNS ゾーン名。Actions では variable に設定する。 |
| `CONFORMANCE_SUITE_URL` | 既定は `https://www.certification.openid.net`。別の試験環境を使う場合は末尾のスラッシュを含まない HTTPS オリジンを指定する。変更時は再デプロイする。Actions では variable に設定する。 |
| `OP_STATE_KEY` | 初回からトークンとは別に暗号化鍵を管理するときの十分に長いランダム値。Actions では secret に設定する。 |

### 鍵と試験データ

新しい CI ランナーでも鍵やクライアントを再利用できるように、各 D1 の `certification_state` に復元用データを暗号化して保存する。HKDF-SHA-256 と AES-256-GCM を使い、アカウント、ゾーン、Worker ごとに鍵を分ける。既定の鍵素材は API トークン。トークンは Worker へ渡さない。**トークンを更新するときは、以前の鍵素材を保持すること。** 初回がトークンのみなら、新しいトークンとともに初回のトークン文字列を `OP_STATE_KEY` に設定すると復元できる。鍵素材を失うと復元できない。別の CI やローカルから同じゾーンへ同時にデプロイしない。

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

## 実装と検証

- npm の `@maronn-openid-connect/cli@0.22.0` と `@maronn-openid-connect/core@0.14.0` を固定した。[generate.ts](scripts/generate.ts) が `postinstall` で Hono の SQL 版を [プロファイル別のオプション](scripts/lib/profiles.ts) で生成する。生成物は `generated/` 以下にあり、再生成で置き換わる。
- [maronn-openid-connect の PR #322](https://github.com/maronnjapan/maronn-openid-connect/pull/322) の未公開の変更は [pnpm のパッチ](patches/maronn-cli-0.22.0.patch) として npm 版 CLI の Hono テンプレートにも適用する。変更内容は SQL での PAR と Dynamic 登録の永続化、Workers の TLS 情報、Workers の型との互換性。次の CLI 更新時に取り込み済みの差分を外す。
- [Workers の起動コード](workers/) は D1、署名鍵、issuer、プロファイルの設定を生成物につなぐ。FAPI 用の試験リソース `GET /accounts` は生成されたトークンストアと DPoP、証明書束縛の検査を使う。
- mTLS の TLS 終端、証明書チェーンと失効の検証は Cloudflare に任せる。`certificatePolicy.source = 'cloudflare'` により `request.cf.tlsClientAuth` の提示・検証成功・未失効のフラグがそろった場合だけ、検証済みの主体 DN と SHA-256 指紋を扱う。OP では登録したクライアントとの対応とアクセストークンの束縛を確認する。外部の `Client-Cert` や転送ヘッダーを信頼しない。プロビジョニングで OpenSSL を使うのは鍵と CSR の作成、発行された主体 DN の読み取りに限る。

```sh
pnpm run generate
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
```

`--dry-run` はクラウドの認証情報を必要とせず、仮のホスト名と秘密値で各バンドルを検証する。ローカルで単体の OIDC Worker を起動する場合は `pnpm run setup:local` の後に `pnpm run dev` を実行する。従来の単体用 `pnpm run deploy:basic` と `pnpm run destroy` は `wrangler.jsonc` の構成専用で、上記の 6 Worker は対象外。

[公式スイートによるローカル試験記録](docs/conformance.md) には実行環境、確認したモジュール、未確認の範囲を記載した。
