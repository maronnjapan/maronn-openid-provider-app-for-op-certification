# OpenID Conformance Suite のローカル試験記録

以下は [aac5ebc](https://github.com/maronnjapan/maronn-openid-provider-app-for-op-certification/commit/aac5ebcde52321d3ba022256db8c301200cc03ef) 時点の記録。CLI 生成後のカスタマイズと `cf deploy` への移行後は、CI のテストとローカル起動試験の結果を参照する。

[実行したモジュールの一覧](conformance.csv) は公式スイート 5.3.5 のローカル実行ログから、プラン、variant、モジュール、バージョンと結果を抜き出したもの。秘密鍵、トークン、アカウント情報、試験用 URL は含まない。同じプラン・variant とモジュール・variant で再試験したものは最後の結果を掲載した。

| Worker | スイートが受理したプラン数 | 確認したモジュールと variant の組み合わせ | PASSED |
|---|---:|---:|---:|
| oidc | 13 | 77 | 77 |
| logout | 24 | 49 | 49 |
| sp | 12 | 69 | 69 |
| jar | 8 | 19 | 19 |
| jarm | 8 | 16 | 16 |
| both | 8 | 44 | 44 |
| 合計 | 73 | 274 | 274 |

## 確認した範囲

73 プランすべてで代表的なモジュールを実行した。異なるモジュール名は 115 種類。FAPI は全 36 プランで Discovery と正常系を実行し、クライアントアサーション、DPoP、JAR、PKCE、トークンの束縛、認可コードの失効・再利用、認可拒否、完了前の PAR 再表示なども選んで実行した。Logout は各フローの全 6 response type で確認した。

初回の Back-Channel Logout の 6 件では、スイート側 nginx からスイート本体へ TLS バージョンと暗号スイートを伝えるヘッダーが不足していた。公式の nginx 設定に合わせて再実行し、6 件とも PASSED になった。

73 プランに適用されるモジュールは、プランごとの重複を含めて計 2,228 件。全モジュールの総当たり、画面の証跡提出、公開された Cloudflare 環境での試験、OpenID Foundation による審査は実施していない。CSV は認定済みであることを示す資料には使えない。

## 実行条件

- [公式スイート](https://gitlab.com/openid/conformance-suite) の Docker イメージ `registry.gitlab.com/openid/conformance-suite@sha256:56db4418e636324ae2f1d3524883fa6b2de1a6d1466b56b7589e93696d46f5ef` をローカルの開発モードで起動。公式 `scripts/run-test-plan.py` はコミット `2757ef4742a67b8458e0742adda70242fd57fb6d` を使用した。
- `scripts/lib/plans.ts` と同じ関数でローカルの issuer とスイートのコールバックを設定し、`/api/plan` が返した対象モジュールから選んだ。試験用コピーだけにブラウザのログイン・同意操作を追加した。認可拒否には別ユーザーを使用した。
- 生成した各 Worker を独立した Node.js 24 プロセスで起動した。D1 の代わりに同じマイグレーションと登録 SQL を適用した SQLite を使用した。試験用の CA と nginx でクライアント証明書を検証し、その結果を試験環境でのみ `request.cf.tlsClientAuth` 形式に変換した。デプロイ対象にこの変換処理は含まれない。
- 別途 Wrangler のローカル D1 にマイグレーションを適用し、workerd で Discovery、公開 JWKS、動的登録と登録後の認可リクエストを確認した。

## デプロイ先での実行

[README](../README.md) の手順でデプロイし、`.deploy/plans/<worker>/index.json` で対象のプランと variant を選ぶ。`file` が示す JSON を同じプランで読み込む。公式 runner を利用する場合、`runner` の文字列と設定ファイルのパスが引数に対応する。ブラウザ操作や画像提出が求められたら、スイートの表示に従って操作する。ローカルのエクスポート ZIP には認証情報が入り得るため、公開リポジトリに追加しない。

### GitHub Actions で自動実行する

[conformance.yml](../.github/workflows/conformance.yml) を **Actions → OIDF conformance tests → Run workflow** から実行すると、手入力なしで公式 runner を動かせる。

- `pnpm run plans` で、暗号化されたデプロイ状態からプラン設定・クライアントシークレット・test-user のパスワードを読み出す。
- [conformance.ts](../scripts/conformance.ts) が各設定にスイートのブラウザ操作（`/login` で test-user としてログイン、`/consent` で承認、`/logout` で確認）を追加する。
- `profiles`（例: `oidc,logout`）と `plans`（プラン ID の glob。例: `config,basic,dynamic-*`）で対象を絞れる。
- 事前に、スイートの **Tokens** 画面で API トークンを発行し、リポジトリの Secret `CONFORMANCE_TOKEN` に登録する。`CLOUDFLARE_API_TOKEN` と `OP_STATE_KEY` はデプロイと同じものを使う。
- シークレットの値は Actions のログでマスクし、設定ファイルはジョブの終わりに削除する。成果物としてはアップロードしない。
- 失敗したモジュールや最後まで進まなかったモジュールは、実行のあとにスイートのログの要点を表示する（`scripts/conformance-followup.py`）。
- `oidcc-server-rotate-keys` は、待っている間に誰も鍵を切り替えないので、最初の実行では必ず失敗する。`rotate_keys`（既定で有効）のときは、実行のあとにこのモジュールを作り直し、全プランのモジュールが現在の JWKS を読んだところで `pnpm run deploy --rotate-oidc-key` を 1 回実行し、新しい鍵が Cloudflare の全拠点に届くまで 60 秒（`ROTATION_SETTLE_SECONDS`）待ってから開始する。スイートはデプロイの確認とは別の拠点から JWKS を読むので、待たないと古い鍵を読むことがある。それでも失敗したモジュールだけ、もう 1 回鍵を切り替えてやり直す。デプロイ中の oidc の署名鍵が切り替わる。鍵を切り替えたくないときだけ、`rotate_keys` を外す。
- 実行の成否は、runner の終了コードではなく、最後の段で決める。runner が成功したとき、または全プランの集計まで進み、失敗したモジュールが `oidcc-server-rotate-keys` だけで、鍵の切り替えの後に合格したときに成功にする。スキップと REVIEW は失敗にしない。runner は、プロバイダが対応しない機能のモジュールのスキップも想定外として失敗にするが、これは想定内のスキップの一覧を渡していないためである。
- OP のエラーページやログイン画面、ログアウトの確認画面、ログアウト完了画面で終わるモジュールは、スイートがその画面を画像の欄に添付する（`scripts/conformance.ts` の `overridesFor()`）。id_token_hint が無いか不正、または登録外の post_logout_redirect_uri を送るログアウトのモジュールは、OP がリダイレクトせずに出す確認画面を添付する。添付した画像は、認定の申請前にスイートの画面で確かめる。
- スイートのブラウザが添付するのは画像ではなくページのソースである。`Screenshots for review` ワークフローに実行の run id を渡すと、目視確認が要るモジュールごとに、モジュールの説明と添付したページの表示文字列をログに出し、ページを成果物に残す（`scripts/review-screenshots.py`）。
- スイートはこのページのソースを文字のまま見せるだけで、画像にはしない。OpenID Foundation の案内は、これらの試験では画面のキャプチャをアップロードするとしているので、同じワークフローを `upload_images` 付きで実行すると、取り込んだページを Chromium で描画した JPEG を、各モジュールに画像として追加する（`scripts/upload-review-images.py`）。画像の説明には、取り込んだページを描画したものだと書く。すでに追加した画像があるモジュールは飛ばす。
- 試験ワークフローは既定で `real_browser` を有効にして実行する。画面のキャプチャが要るモジュールには、スイートのブラウザの手順を渡さず（`pnpm run conformance:prepare --real-browser`）、手作業の試験者と同じく「この URL を開いてください」の状態にする。`scripts/real-browser.py` がそのモジュールを見つけ、モジュールごとに専用の仮想画面で、アドレスバーのある通常の Chromium を開き、同じ手順（ログイン、同意、ログアウトの確認）をたどる。期待した画面が出たら、アドレスバーを含む画面全体をキャプチャし、モジュールの画像の差し込み口にアップロードする。Cookie はモジュールの中で引き継ぐので、`prompt=login` や `max_age` の 2 回目の認可は、ログイン済みのブラウザで本当にもう一度ログイン画面が出ることを写す。撮った画像は成果物 `real-browser-captures` に残る。
