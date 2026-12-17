# 認定試験に使う 6 アプリの再現手順

公開した Worker のソースは、このリポジトリの [generated/](../generated/) にある。アプリを動かす共通処理は [src/](../src/)、適用するデータベースの変更は [migrations/](../migrations/) にある。CI はコミット内のファイルを型検査・テストし、[cloudflare.config.ts](../cloudflare.config.ts) でプロファイルごとに `generated/<worker>/worker.ts` を指定してバンドルする。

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

```bash
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
git status --porcelain --untracked-files=all -- generated/
```

6 件の `started locally and passed deployment probes` と `dry-run (6 Workers)` の全行の `OK` を確認する。最後のコマンドに出力がなければ、公開対象のソースは取得時から変わっていない。ローカル試験では一時 D1 と試験用の鍵を使用し、Cloudflare によるクライアント証明書の検証結果を模擬する。公開先の TLS と公式スイートの合否は別途確認する。

## 3. CLI から同じソースを再現する

この手順は任意で、CI では実行しない。次のコマンドは一時ディレクトリに生成してカスタマイズを適用し、GitHub から取得した 6 ディレクトリと `git diff --no-index` で比較する。比較対象には `.maronn-openid-connect.json`、SQL、各エンドポイント、`worker.ts` も含む。既存のアプリは上書きしない。

```bash
pnpm run generate:check
```

各 Worker について `matches the customized CLI output` が表示され、終了コードが 0 なら一致。ファイルの追加・削除・変更があればパスを表示して失敗する。差が出たらまずコミット SHA、ロックファイル、ローカルの変更を確認する。

### CLI に渡す引数

[generate.ts](../scripts/generate.ts) は `@maronn-openid-connect/cli@0.23.0` の `maronn-oidc generate hono --db sql` に、[profiles.ts](../scripts/lib/profiles.ts) の引数と `-o <出力先>` を加える。各アプリは `@maronn-openid-connect/core@0.14.0` を使う。

| Worker のソース | 追加引数 | 生成時の設定 |
|---|---|---|
| [oidc](../generated/oidc/worker.ts) | `--enable dynamic-client-registration` | [設定](../generated/oidc/.maronn-openid-connect.json) |
| [logout](../generated/logout/worker.ts) | `--enable rp-initiated-logout,session-management,frontchannel-logout,backchannel-logout` | [設定](../generated/logout/.maronn-openid-connect.json) |
| [sp](../generated/sp/worker.ts) | `--fapi2 --scope accounts` | [設定](../generated/sp/.maronn-openid-connect.json) |
| [jar](../generated/jar/worker.ts) | `--fapi2 --scope accounts --enable request-object` | [設定](../generated/jar/.maronn-openid-connect.json) |
| [jarm](../generated/jarm/worker.ts) | `--fapi2 --scope accounts --enable jarm` | [設定](../generated/jarm/.maronn-openid-connect.json) |
| [both](../generated/both/worker.ts) | `--fapi2 --scope accounts --enable request-object,jarm` | [設定](../generated/both/.maronn-openid-connect.json) |

### CLI の出力から変更した箇所を確認する

例として `sp` のカスタマイズ前のファイルを別の場所に生成する。`git diff` は差分がある場合に 1 を返す。手順 3 の一致確認とは別に、ここでは次に挙げる変更が表示されるのが正常。

```bash
raw=$(mktemp -d)
pnpm exec maronn-oidc generate hono --db sql --fapi2 --scope accounts -o "$raw/sp"
git diff --no-index --stat -- "$raw/sp" generated/sp
```

[customize.ts](../scripts/lib/customize.ts) は次の順で生成物を変更する。

1. 全アプリの `db/instance.ts` から [D1 接続処理](../src/database.ts) を参照する。生成された SQL ストアはそのまま使う。`db/schema.sql` と公開時の [D1 マイグレーション](../migrations/) は用途が異なる。公開時はマイグレーションを順番に適用する。
2. [workers/](../workers/) の `oidc.ts`、`logout.ts`、`fapi.ts` のいずれかを `worker.ts` として配置する。FAPI の 4 件は同じ起動処理を使い、JAR と JARM の有効化は上表の CLI 引数で決まる。
3. FAPI では [静的クライアントの主体 DN 照合](../patches/static-subject-dn.patch) を適用する。`features/mtls/certificate.ts` の元の実装を `rfc9440.ts` に残し、`request.ts` と `certificate.ts` から [Cloudflare の検証済み情報を読み取る処理](../src/mtls.ts) を参照する。`GET /accounts` は生成されたトークンストア、DPoP、証明書束縛の検査を使う。
4. Workers の型に合うよう、FAPI の DPoP と Logout の Web API 呼び出しを調整する。想定していた置換箇所が消えた場合やパッチを適用できない場合は生成を中断する。

## 4. アプリを更新する場合

この操作は `generated/<worker>/` の 6 ディレクトリを置き換える。手作業で加えた変更が残っていない作業ツリーで実行する。修正内容に応じて `scripts/lib/profiles.ts`、`workers/`、`scripts/lib/customize.ts`、`patches/` を編集する。CLI やコアを更新する場合は依存バージョンとロックファイルも更新する。

```bash
pnpm run generate
pnpm run generate:check
git status --short --untracked-files=all -- generated/
git diff --stat -- generated/
pnpm run typecheck
pnpm test
pnpm run deploy --dry-run
```

新規ファイルも含めて差分を確認し、生成元の変更と `generated/` の完成版を同じコミットに含める。`.deploy/`、`.dev.vars`、`.cloudflare/`、鍵、証明書、試験プランの秘密値は含めない。公開方法は [README のセットアップ](../README.md#デプロイのセットアップ) を参照。
