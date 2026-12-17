# 認定試験に使う 6 アプリの再現手順

[apps/](../apps/) の下に 6 つのアプリがある。各フォルダに起動コード、OP のソース、Cloudflare 連携、ローカル用の設定と依存関係をまとめた。CI はコミット内のファイルを型検査・テストし、[cloudflare.config.ts](../cloudflare.config.ts) で `apps/<アプリ名>/worker.ts` を指定してバンドルする。公開時の [D1 マイグレーション](../migrations/) と認定用の一括デプロイ処理はリポジトリ直下にある。

## 1. 公開時と同じコミットを取得する

GitHub Actions の該当実行で **Summary → deploy (6 Workers)** の全行が `OK` になったことを確認する。**Provider sources at** のリンク先は、その実行のコミットに固定されている。審査用の記録には、このリンク、コミット SHA、Actions の実行 URL、対象の issuer とプラン名を残す。`dry-run` だけの実行では公開されていない。

Git、Node.js 24.22.0、pnpm 11.25.0、OpenSSL が使える Linux 環境で、新しい作業ディレクトリに取得する。以下の `SHA` を対象のコミットの 40 桁の値に置き換える。公開環境の API トークン、証明書、秘密鍵は手順 1〜4 のどこでも使わない。

```bash
git clone https://github.com/maronnjapan/maronn-openid-provider-app-for-op-certification.git
cd maronn-openid-provider-app-for-op-certification
SHA='対象コミットの40桁のSHA'
git switch --detach "$SHA"
git rev-parse HEAD
node --version
pnpm --version
pnpm install --frozen-lockfile --ignore-scripts
```

`git rev-parse HEAD` が指定した SHA と同じことを確認する。CLI とコアのバージョンは [package.json](../package.json)、間接依存を含むバージョンと整合性情報は [pnpm-lock.yaml](../pnpm-lock.yaml) に固定している。インストール時のアプリ生成処理はない。

## 2. GitHub にあるソースで検証する

### 1 アプリだけを起動する場合

手順 1 の最後のインストールを省略し、リポジトリ直下から次を実行する。ここでは `sp` を例にしている。フォルダ内の [README](../apps/sp/README.md) に起動後の確認方法を記載した。

```bash
cd apps/sp
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run build
pnpm run dev
```

このアプリの配布用コピーは、リポジトリ直下で `git archive --format=zip --output=../sp.zip HEAD:apps/sp` を実行して作成できる。コミットに含まれないローカルの鍵やデータは入らない。CI でも各アプリを単独で取り出し、各フォルダのロックファイルからインストールして型検査する。

### 6 アプリをまとめて確認する場合

手順 1 の依存インストールを済ませ、リポジトリ直下で実行する。

```bash
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
git status --porcelain --untracked-files=all -- apps/
```

6 件の `started locally and passed deployment probes` と `dry-run (6 Workers)` の全行の `OK` を確認する。最後のコマンドに出力がなければ、公開対象のソースは取得時から変わっていない。ローカル試験では一時 D1 と試験用の鍵を使用し、Cloudflare によるクライアント証明書の検証結果を模擬する。公開先の TLS と公式スイートの合否は別途確認する。

## 3. CLI から同じソースを再現する

この手順は任意で、CI では実行しない。次のコマンドは一時ディレクトリに生成してカスタマイズを適用し、GitHub から取得した各アプリの `src/`と `git diff --no-index` で比較する。比較対象には `.maronn-openid-connect.json`、SQL、各エンドポイントを含む。`worker.ts` や `cloudflare.ts` など `src/` の外にあるファイルはリポジトリのものをそのまま使う。既存のアプリは上書きしない。

```bash
pnpm run generate:check
```

各 Worker について `matches the customized CLI output` が表示され、終了コードが 0 なら一致。ファイルの追加・削除・変更があればパスを表示して失敗する。差が出たらまずコミット SHA、ロックファイル、ローカルの変更を確認する。

### CLI に渡す引数

[generate.ts](../scripts/generate.ts) は `@maronn-openid-connect/cli@0.23.0` の `maronn-oidc generate hono --db sql` に、[profiles.ts](../scripts/lib/profiles.ts) の引数と `-o <出力先>` を加える。各アプリは `@maronn-openid-connect/core@0.14.0` を使う。

| Worker のソース | 追加引数 | 生成時の設定 |
|---|---|---|
| [oidc](../apps/oidc/worker.ts) | `--enable dynamic-client-registration` | [設定](../apps/oidc/src/.maronn-openid-connect.json) |
| [logout](../apps/logout/worker.ts) | `--enable rp-initiated-logout,session-management,frontchannel-logout,backchannel-logout` | [設定](../apps/logout/src/.maronn-openid-connect.json) |
| [sp](../apps/sp/worker.ts) | `--fapi2 --scope accounts` | [設定](../apps/sp/src/.maronn-openid-connect.json) |
| [jar](../apps/jar/worker.ts) | `--fapi2 --scope accounts --enable request-object` | [設定](../apps/jar/src/.maronn-openid-connect.json) |
| [jarm](../apps/jarm/worker.ts) | `--fapi2 --scope accounts --enable jarm` | [設定](../apps/jarm/src/.maronn-openid-connect.json) |
| [both](../apps/both/worker.ts) | `--fapi2 --scope accounts --enable request-object,jarm` | [設定](../apps/both/src/.maronn-openid-connect.json) |

### CLI の出力から変更した箇所を確認する

例として `sp` のカスタマイズ前のファイルを別の場所に生成する。`git diff` は差分がある場合に 1 を返す。手順 3 の一致確認とは別に、ここでは次に挙げる変更が表示されるのが正常。

```bash
raw=$(mktemp -d)
pnpm exec maronn-oidc generate hono --db sql --fapi2 --scope accounts -o "$raw/sp"
git diff --no-index --stat -- "$raw/sp" apps/sp/src
```

[customize.ts](../scripts/lib/customize.ts) は次の順で生成物を変更する。

1. 全アプリの `db/instance.ts` から [D1 接続処理](../apps/sp/cloudflare.ts) を参照する。生成された SQL ストアはそのまま使う。`db/schema.sql` と公開時の [D1 マイグレーション](../migrations/) は用途が異なる。公開時はマイグレーションを順番に適用する。
2. FAPI では [静的クライアントの主体 DN 照合](../patches/static-subject-dn.patch) を適用する。`features/mtls/certificate.ts` の元の実装を `rfc9440.ts` に残し、`request.ts` と `certificate.ts` から [Cloudflare の検証済み情報を読み取る処理](../apps/sp/mtls.ts) を参照する。`GET /accounts` は生成されたトークンストア、DPoP、証明書束縛の検査を使う。
3. Workers の型に合うよう、FAPI の DPoP と Logout の Web API 呼び出しを調整する。想定していた置換箇所が消えた場合やパッチを適用できない場合は生成を中断する。

## 4. アプリを更新する場合

`pnpm run generate` は `apps/<アプリ名>/src/` を置き換える。`src/` 内の差分を確認し、再適用が必要な変更を `scripts/lib/profiles.ts`、`scripts/lib/customize.ts`、`patches/` に反映してから実行する。`pnpm run generate sp` と `pnpm run generate:check sp` なら `sp` のみに絞れる。各アプリの `worker.ts`、`cloudflare.ts`、`local.ts`、`mtls.ts`、設定ファイルはそのまま残る。CLI やコアを更新する場合は、ルートと対象アプリの依存バージョンおよびロックファイルも確認する。

```bash
pnpm run generate
pnpm run generate:check
git status --short --untracked-files=all -- apps/
git diff --stat -- apps/
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
```

新規ファイルも含めて差分を確認し、生成元の変更と `apps/` の完成版を同じコミットに含める。`.deploy/`、`.dev.vars`、`.cloudflare/`、鍵、証明書、試験プランの秘密値は含めない。公開方法は [README のセットアップ](../README.md#デプロイのセットアップ) を参照。
