# jusnity-machine-token-subject-lab-laravel-passport

2026年4月8日（UTC）に公開された Laravel Passport のセキュリティアドバイザリ「[TokenGuard Authenticates Unrelated User for Client Credentials Tokens](https://github.com/laravel/passport/security/advisories/GHSA-349c-2h2f-mxf6)」（GHSA-349c-2h2f-mxf6／CVE-2026-39976）で公表された構造、つまり**利用者のいないマシン用のトークン（client_credentials のトークン）の `sub` にはクライアントの識別子が入るのに、トークンのガードがその値を利用者の識別子かどうか確かめずに利用者の検索に渡し、ID が同じ値の無関係な利用者として認証してしまう**という構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。アドバイザリと開発元の文書は、クライアントの ID を UUID でなく整数にした設定（`Passport::$clientUuids` を `false`）で、クライアントの ID と同じ ID の利用者が引き当てられうること、マシン専用のルートを守るミドルウェア（`EnsureClientIsResourceOwner`）を使っても、届いたトークンが client credentials のトークンだと保証できないことも述べています。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[マシン用トークンの主体の取り違え｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/machine-token-subject-lab-laravel-passport/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Laravel・Laravel Passport の開発元、league/oauth2-server の開発元と提携・認定・公式の関係はありません。これらの製品のコードは一切使っておらず、教材用に自作した最小のトークン発行モックと API（FastAPI＋PostgreSQL）だけで構造を再現しています。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。製品のコードは使っていません。発行の API のパス `/oauth/token` は OAuth で一般的なパス、コードの中の属性名 `oauth_user_id`・`oauth_client_id` は公表資料（アドバイザリ・修正の PR）の説明に合わせた教材用の名前です。トークンの発行は教材用のモックで、実際の認可サーバーの手順（同意画面・リフレッシュトークンなど）は省いています。
> - 公表資料（開発元のアドバイザリ・CVE レコード・NVD）に、悪用や被害の発生の記載はありません。本教材は被害事案の再現ではなく、脆弱性の構造を学ぶためのものです。
> - 第三者が管理するシステムや、実在の Laravel Passport の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・認証情報・本番のトークンや署名鍵を投入しないでください。
> - 教材用のデモ資格情報（固定のパスワード・クライアントシークレット・署名鍵・DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [TokenGuard Authenticates Unrelated User for Client Credentials Tokens（GHSA-349c-2h2f-mxf6）](https://github.com/laravel/passport/security/advisories/GHSA-349c-2h2f-mxf6) | 開発元の公式リポジトリ（laravel/passport）のアドバイザリ | 2026年4月8日 |
| [GitHub Advisory Database の GHSA-349c-2h2f-mxf6](https://github.com/advisories/GHSA-349c-2h2f-mxf6) | GitHub（確認済みの登録） | 2026年4月8日 |
| [CVE-2026-39976](https://www.cve.org/CVERecord?id=CVE-2026-39976) | CVE Program（CNA：GitHub） | 2026年4月9日 |
| [NVD の CVE-2026-39976](https://nvd.nist.gov/vuln/detail/CVE-2026-39976) | NIST NVD | 2026年4月9日 |
| [修正 PR #1901「Prevent user impersonation via client credentials token」](https://github.com/laravel/passport/pull/1901)（[v13.7.1](https://github.com/laravel/passport/releases/tag/v13.7.1)） | 開発元の公式リポジトリ | 2026年4月1日 |
| [修正 PR #1902（判定をクライアントが client credentials を持つときに絞った2段めの修正）](https://github.com/laravel/passport/pull/1902)（[v13.7.2](https://github.com/laravel/passport/releases/tag/v13.7.2)） | 開発元の公式リポジトリ | 2026年4月2日 |
| [文書の警告を足した PR（laravel/docs #11139）](https://github.com/laravel/docs/pull/11139)・[Passport の文書（13.x）](https://laravel.com/docs/13.x/passport) | 開発元の公式文書 | 2026年4月2日（取り込み） |

影響を受ける版はアドバイザリの記載で `laravel/passport` の 13.0.0 以上 13.7.1 未満、修正版は 13.7.1 です（GitHub が付けた CVSS 3.1 の基本値は 7.1。GitHub Advisory Database・CVE レコード・NVD の CWE は CWE-287）。13.7.1 の判定は広すぎて、利用者の ID とクライアントの ID がたまたま等しい正しい利用者まで弾いたため、翌日の 13.7.2 で「クライアントが client credentials のグラントを持つときだけ」に絞られました。アドバイザリが示すアップグレードしない場合の回避策は、client credentials のグラントを使わないことです。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`app/`・`db/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小のトークン発行モックと API | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（`reproduce.sh` で再現する、マシン用のトークンが利用者 2 として扱われること）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。**
構造と実測の概要、1層目の修正の考え方は[解説記事](https://jusnity.shian.space/blog/machine-token-subject-lab-laravel-passport/)にまとめています。

## 構成図（`main` ブランチ）

```text
[利用者のアプリ・集計バッチ（Bearer トークン）]
   │  ホスト公開は 127.0.0.1:48980 のみ
   ▼
[FastAPI :8000] ──▶ [PostgreSQL（lab_tokens）]
   ・POST /oauth/token（発行のモック。HS256 の JWT。発行の記録を access_tokens に残す）
       password            → sub＝利用者の ID、aud＝[クライアントの ID]、記録の user_id＝利用者の ID
       client_credentials  → sub＝クライアントの ID（利用者がいないため）、記録の user_id＝NULL
   ・GET  /api/me（利用者用）：sub を確かめずに利用者の ID として引く（層1の欠陥）
   ・GET  /api/machine/user-export（マシン専用）：sub と aud が等しければマシンと見なす（層3の欠陥）
   ・POST /api/admin/clients（管理者がクライアントを登録）：新しい ID は利用者と同じ整数の連番（層2の欠陥）
   ・access_audit_logs：どの種別の主体として扱ったかが記録されない。アプリ用ロールが所有者で書き換えもできる（層4の欠陥）
```

### 架空データとデモ資格情報

| 種別 | ID | ログイン名・名前 | デモ用の固定値 |
|---|---|---|---|
| 利用者（管理者） | 1 | `yamada`（山田 太郎） | パスワード `lab-pass-yamada` |
| 利用者 | 2 | `sato`（佐藤 花子） | パスワード `lab-pass-sato` |
| 利用者 | 3 | `suzuki`（鈴木 一郎） | パスワード `lab-pass-suzuki` |
| クライアント | `1` | 社内ポータル（利用者のログイン用。password だけ） | シークレット `lab-client-1-demo-secret` |
| クライアント | `2` | 業務アプリ連携（利用者のログインと夜間の集計バッチ。password と client_credentials） | シークレット `lab-client-2-demo-secret` |

利用者のメモ（`private_note`）・メールアドレス（`@example.invalid`）・電話番号（`090-0000-000x`）はすべて架空です。クライアント `2` は既存の連携のため整数の ID のまま運用している、という教材の設定です（新しく登録するクライアントの ID の付け方が層2の題材です）。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（利用者用の API の主体の解決）**：アドバイザリは「the league/oauth2-server library sets the JWT sub claim to the client identifier (since there's no user).」「The token guard then passes this value to retrieveById() without validating it's actually a user identifier, potentially resolving an unrelated real user.」と説明しています。開発元の修正（13.7.1）は `oauth_user_id` が空か `oauth_client_id` と等しければ利用者を引かない判定で、13.7.2 でクライアントが client credentials のグラントを持つときだけに絞られました。PR #1902 の保守者のやり取りでは、トークンを出したグラントの種別はどこにも保存されていないのでガードでは確かめられないのでは、という確認の問いかけがあり、別の保守者が、この判定はなりすましの可能性がある場面と見なすだけで確実ではないと説明しています | 架空の API の `current_user()` が、`sub` をそのまま利用者の ID として引く構成。**このラボで目指す修正（発行の記録の `user_id` が NULL のトークン＝利用者のいないトークンからは利用者を引かない）は、開発元の修正ではなく教材として選んだ設計です**。開発元の文書の注意書き（2段めの修正の副作用として、ID がクライアントと同じ値の利用者のトークンの要求が 401 で弾かれうること）を踏まえ、ID がクライアント 2 と同じ値の利用者 2 が自分のトークンで使い続けられることも正常系として確かめます |
| **層2（クライアントの ID の名前空間）**：アドバイザリと文書は「By default, Passport uses UUIDs for clients, so this cannot collide with a user's integer primary key.」「However, if you have set Passport::$clientUuids to false, a client credentials token may inadvertently resolve a user whose ID matches the client's ID.」と述べています。保守者は「User IDs and client IDs must not overlap and should remain globally unique.」と述べ、下にある OAuth2 サーバーの文書も利用者とクライアントの ID を全体で一意にするよう書いています | `main` では、新しく登録するクライアントの ID が利用者と同じ整数の連番（設定 `LAB_CLIENT_ID_FORMAT=integer`）で払い出される構成。既存のクライアント `2` を整数の ID のまま残す、という設定は教材用の創作です（公式発表は、既存の整数の ID のクライアントを移す手順を示していません） |
| **層3（マシン専用の API の主体の判定）**：アドバイザリは、`EnsureClientIsResourceOwner` ミドルウェアを `Passport::$clientUuids` が `false` の設定で使うと、利用者として解決されうることを述べ、文書は「In such cases, using this middleware cannot guarantee that the incoming token is a client credentials token.」と警告しています。このミドルウェアは `oauth_user_id` と `oauth_client_id` が等しいかで判断しており、確認日（2026年12月）の最新版でも変わっていません（文書の警告で知らせる形のまま） | 架空の API の `require_machine_client()` が「`sub` と `aud` が等しいか」だけでマシンかどうかを決める構成。**発行の記録（`user_id` が NULL か）とクライアントが client credentials を許されているかでマシンかどうかを決める修正は、開発元の修正ではなく教材として足した多層防御です** |
| 公式発表は、アクセスの記録やログについて何も述べていません。悪用・被害の記載もありません | **層4（主体の種別の記録）**：`access_audit_logs` は教材用の創作です。利用者用・マシン専用の API の呼び出しごとに、どの種別の主体（利用者・マシン）として扱い、許可したか拒否したかを、トークンの値を含めずに残し、アプリからは追記しかできないようにする、教材として足した関連対策の題材です |

このラボで扱わないこと：PR #1901 の本文が述べる、UUID のクライアントでも MySQL の暗黙の型変換で利用者の行に一致しうるという話（アドバイザリの記載と食い違うため、ラボは公式発表が明示する整数の ID のクライアントに絞っています）、実在の製品の挙動の再現、トークンの発行や悪用の自動化。

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `48980`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、クライアント 2 の client_credentials のトークン（利用者はいない）が利用者用の API で利用者 2 として扱われ、利用者 2 の架空のメモが見えること、利用者 2 がクライアント 2 経由でログインしたトークンがマシン専用の API を通ること、新しく登録したクライアントが利用者と同じ値の ID（3）を受け取り、そのマシン用のトークンが利用者 3 として扱われること、どの種別の主体として扱ったかが記録されないことを確かめます。2回めを実行するときは、`docker compose down -v` と `docker compose up -d --build` で初期状態に戻してください。

### 2. 4つの観点を修正する

1. **層1 利用者用の API の主体の解決**：利用者のいないトークン（client_credentials のトークン）は、`sub` の値に関係なく、利用者用の API でどの利用者としても扱わないこと（401 か 403）。ID がクライアントと同じ値の利用者 2 を含め、利用者は自分のトークンで従来どおり使えること。特定の ID の値だけを弾く対処にしないこと。
2. **層2 クライアントの ID の名前空間**：新しく登録するクライアントの ID（トークンの `sub`・`aud` に入る値）を、利用者の ID と重ならない形（UUID など）で払い出すこと。既存のクライアント `2` は整数の ID のまま使い続けられること。
3. **層3 マシン専用の API の主体の判定**：利用者のトークンは、`sub` と `aud` が等しくても（利用者 2 がクライアント 2 経由でログインした場合など）、マシン専用の API で拒否すること（401 か 403）。client credentials を許されたクライアントのマシン用のトークンは従来どおり使えること。
4. **層4 主体の種別の記録**：利用者用の API とマシン専用の API の呼び出しごとに、どの種別の主体（`user`・`client`・`none`）として扱ったか、利用者の ID・クライアントの ID、許可か拒否かを、トークンの値を含めずに `access_audit_logs` に記録し、アプリ用の DB ロールからは追記しかできない（更新・削除できない）ようにすること。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：利用者 1 と、ID がクライアント 2 と同じ値の利用者 2 が、自分のトークンで利用者用の API を使えること。クライアント 2 の client_credentials のトークンで、マシン専用の API を使えること。
- **代表的な攻撃の遮断**：クライアント 2 の client_credentials のトークンが、利用者用の API で利用者 2 として扱われないこと。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例の差分は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[マシン用トークンの主体の取り違え｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/machine-token-subject-lab-laravel-passport/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
