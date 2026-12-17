# OpenID Connect Logout

RP-Initiated Logout、Session Management、Front-Channel Logout、Back-Channel Logout の試験用 OP。 このフォルダだけで起動できる。Node.js 24.22.0 と pnpm 11.25.0 で動作を確認している。

## 起動する

この README と同じディレクトリで実行する。Cloudflare のアカウントや API トークンは不要。

```bash
pnpm install --frozen-lockfile
pnpm run dev
```

[local.ts](local.ts) がローカル D1 にテーブル、開発用ユーザーとクライアントを用意し、署名鍵を `.dev.vars` に保存する。Wrangler が起動したら、別のターミナルで issuer と公開鍵を確認する。

```bash
curl -fsS http://127.0.0.1:8788/.well-known/openid-configuration
curl -fsS http://127.0.0.1:8788/.well-known/jwks.json
```

- issuer は `http://127.0.0.1:8788`。ホスト名とポートは [wrangler.jsonc](wrangler.jsonc) に合わせる。
- [開発用ユーザー](src/development.ts) は `testuser` と `otheruser`。パスワードはどちらも `password`。
- クライアント ID は `local-client`、リダイレクト URI は `http://127.0.0.1:3000/callback`。コールバックを受けるクライアントは別途起動する。
- 認証方式は `client_secret_basic`。クライアントシークレットは `.wrangler/client-secret` にある。ログアウト後のリダイレクト URI は `http://127.0.0.1:3000/logged-out`。

[ローカルの認可リクエスト](http://127.0.0.1:8788/authorize?client_id=local-client&response_type=code&scope=openid&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback&state=local)でログイン画面を確認できる。

`.dev.vars`、`.wrangler/` は開発専用。認定用の公開環境に持ち込まず、Git に追加しない。

## コードとビルド

[worker.ts](worker.ts) がエントリーポイント。[src/](src/) に OpenID Provider の処理、[cloudflare.ts](cloudflare.ts) に D1 接続とリクエストの受け付け、[signing-key.ts](signing-key.ts) に署名鍵の読み込みがある。インストールや起動でソースの再生成は行わない。

```bash
pnpm run typecheck
pnpm run build
```

`build` は Wrangler の `--dry-run` でバンドルを検証する。外部への公開は行わない。
