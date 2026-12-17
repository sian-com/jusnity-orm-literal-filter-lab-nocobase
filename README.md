# jusnity-orm-literal-filter-lab-nocobase

2026年6月11日（UTC）に NocoBase の公式リポジトリで公開されたセキュリティアドバイザリ「[SQL injection in /api/myInAppChannels:list filter to PG-superuser RCE](https://github.com/nocobase/nocobase/security/advisories/GHSA-p849-8hwh-84j9)」（GHSA-p849-8hwh-84j9、CVE-2026-52887）で公表された構造、つまり**ORM（Sequelize）を使っていても、一覧 API の絞り込みの値を型の変換もバインドもせずに `Sequelize.literal()` のテンプレート文字列へ継ぎ足していた**という構造と、影響を大きくした周りの設定（既定で有効な自己登録、データベースのスーパーユーザーのロール）を、ローカル環境（`127.0.0.1`）だけで確かめて直す演習ができる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[ORM の生リテラルへの値の継ぎ足し｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/orm-literal-filter-lab-nocobase/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。NocoBase の開発元と提携・認定・公式の関係はありません。製品のコードは一切使っておらず、教材用に自作した最小の通知チャネル API（Node.js＋Sequelize＋PostgreSQL）だけで構造を再現しています。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。製品の実在の API パス・関数名・項目名は使っていません（このラボの一覧 API は `GET /api/channels`、絞り込みの項目は `lastNoticeTs` という架空の命名です）。
> - 本件は公開製品の脆弱性で、特定の企業や組織が侵害された事案ではありません。公表資料（開発元のアドバイザリ・CVE レコード・NVD）に、実際の悪用や被害の発生の記載はありません。本教材は被害事案の再現ではなく、脆弱性の構造を学ぶためのものです。
> - **攻撃用の文字列は含めていません。** このラボの検査は、数値ではない普通の値（英字・空文字・オブジェクトなど）が 400 で拒否されるか、生リテラルへの補間がコードに残っていないか、アプリ用の DB ロールの属性、自己登録の既定の設定という「境界があるか無いか」だけを判定します。データベース上でのプログラムの実行や、時間差による推測は再現しません。
> - 第三者が管理するシステムや、実在の NocoBase の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定のパスワード・固定の DB パスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [GitHub セキュリティアドバイザリ GHSA-p849-8hwh-84j9](https://github.com/nocobase/nocobase/security/advisories/GHSA-p849-8hwh-84j9) | 開発元の公式リポジトリ | 2026年6月11日 |
| [GitHub Advisory Database の項目 GHSA-p849-8hwh-84j9](https://github.com/advisories/GHSA-p849-8hwh-84j9) | GitHub | 2026年7月31日 |
| [修正のプルリクエスト #9630](https://github.com/nocobase/nocobase/pull/9630) と [修正コミット 68d64e3f](https://github.com/nocobase/nocobase/commit/68d64e3fcfb8be2ae4f3bfc9e1ee3f85b87c89ce) | 開発元の公式リポジトリ | 2026年6月3日（マージ） |
| [リリース v2.0.61](https://github.com/nocobase/nocobase/releases/tag/v2.0.61) | 開発元の公式リポジトリ | 2026年6月3日 |
| [CVE-2026-52887](https://www.cve.org/CVERecord?id=CVE-2026-52887) | CVE（採番は GitHub） | 2026年7月15日 |
| [NVD の CVE-2026-52887](https://nvd.nist.gov/vuln/detail/CVE-2026-52887) | NIST NVD | 2026年7月15日 |

影響を受ける版は GitHub Advisory Database の記載で `<= 2.0.60`、修正版は 2.0.61 です（CVSS 3.1 の基本値 10.0 は GitHub が付けた値。CWE は CWE-89）。開発元のアドバイザリによると、この API に届くにはログインが要ります。ただし既定の設定では自己登録が有効なので、そのアカウントは誰でも作れます。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`app/`・`db/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小の通知チャネル API | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の境界が無いことの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（数値ではない値が SQL の組み立てまで届くこと）が、DB に届く前に 400 で止まることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では数値ではない値が 400 で止まらないため**失敗（非0終了）します**。修正後に、正常系を保ったまま数値ではない値を DB に届く前に 400 で拒否できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層修正の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。**
構造と実測の概要は[解説記事](https://jusnity.shian.space/blog/orm-literal-filter-lab-nocobase/)にまとめています。

## 構成図（`main` ブランチ）

```text
[クライアント（Bearer トークン）]
   │  ホスト公開は 127.0.0.1:48480 のみ
   ▼
[Node.js（http）＋ Sequelize :3000] ──▶ [PostgreSQL 16（lab_notice）]
   ・POST /api/auth/signup ：誰でもアカウントを作れる（auth_methods.allow_signup の既定が true）（層4の欠陥）
   ・POST /api/auth/signin ：ログインしてトークンを得る
   ・GET  /api/channels?filter={"lastNoticeTs":{"$lt":<ミリ秒>}}
       └ 自分の通知チャネルを、最新の通知時刻で絞り込む
       └ $lt の値を検証せずに使う（数値ではない値も SQL の組み立てまで届く）（層1の欠陥）
       └ Sequelize.literal(`${LAST_TS_SQL} < ${lt}`) で値を SQL の文字列へ継ぎ足す（層2の欠陥）
   ・DB：POSTGRES_USER で作られた notice_app（スーパーユーザー）でアプリが接続する（層3の欠陥）
```

架空データ：利用者は yamada（山田 太郎）・sato（佐藤 花子）・lab_admin（管理者 デモ）で、メールアドレスは `@example.invalid` です。パスワードはデモ用の固定値（`Yamada-Demo-2026`・`Sato-Demo-2026`・`Admin-Demo-2026`）です。通知チャネルと通知もすべて架空です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（値の検証）**：開発元のアドバイザリは、一覧 API の `latestMsgReceiveTimestamp` の `$lt` の値が「no escape, type cast, or parameter binding」で `Sequelize.literal()` のテンプレート文字列に継ぎ足されていたと述べています。修正のプルリクエストは「Accept only finite numeric values, including numeric strings used by query parameters.」と、不正な値を「a 400 response before reaching SQL construction」で拒否することを挙げています | 架空の `GET /api/channels` の `lastNoticeTs.$lt` を検証せずに使う構成。数値ではない値は 400 で止まらず、SQL の組み立てまで届いて DB のエラー（HTTP 500）になります。値が 0 のときに条件が付かない点も、修正前のコードの判定（真偽の判定）に合わせています |
| **層2（生リテラルへの補間）**：修正のプルリクエストは「Replace direct literal interpolation of the user value with `Sequelize.where(Sequelize.literal(...), Op.lt, parsedNumber)`.」と述べています（値が DB へどう送られるか、たとえばバインド変数になるかまでは述べていません） | `` Sequelize.literal(`${LAST_TS_SQL} < ${lt}`) `` で値を SQL の文字列に継ぎ足す構成。左辺の副問い合わせ（`LAST_TS_SQL`）はアプリが組み立てた固定の文字列です |
| **層3（DB ロールの権限）**：開発元のアドバイザリは、配布している compose の `POSTGRES_USER` で作られる DB ロールがスーパーユーザー（`rolsuper`）になり、`COPY ... TO PROGRAM` によって**データベースのコンテナの中で**コマンドが実行されうると述べています。修正コミットはこの設定を変えていません（アドバイザリが書く PostgreSQL の版と、検証された版の compose の実物の版は一致しないため、ここでは版に触れません） | `POSTGRES_USER: notice_app` で作ったロールでアプリが接続する構成。このラボはロールの属性（`rolsuper`）と、`pg_has_role` で見た `pg_execute_server_program` の権限（スーパーユーザーは実際の所属が無くても常に true になります）だけを確かめ、プログラムの実行は再現しません。最小権限のロールに分けるのは、**開発元の修正には含まれない、教材として足した多層防御**です |
| **層4（自己登録の既定）**：開発元のアドバイザリは、既定の認証方式が `allowSignUp: true` で配布され、管理者の関与なしにアカウントを作れるため、ログインが要る API に匿名の訪問者が届くと述べています。修正コミットはこの既定を変えていません | `auth_methods.allow_signup` の既定が `true` の構成。既定で無効にするのは、**開発元の修正には含まれない、教材として足した多層防御**です（公式発表は回避策として自己登録を止めることを指示していません） |
| 開発元のアドバイザリは、このリソースの全アクションがログイン済みの全ロールに許可されていたことと、DB ドライバが複数の文をまとめて受け付けることも原因に挙げています | このラボの一覧 API はログインした本人の通知チャネルだけを返します（ロールの設計は層にしていません）。複数の文の実行は再現しません |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `48480`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。
- 初回の `docker compose up -d --build` では、Node.js の依存パッケージ（`app/package-lock.json` で固定した版）を npm レジストリから取得します。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、次の4点を確かめます（攻撃用の文字列は使いません）。

- 層4：ログイン前の訪問者が自分でアカウントを作り、ログインして一覧 API に届くこと
- 層1：絞り込みの値に英字・オブジェクト・真偽値を渡すと、400 で止まらずに DB のエラー（HTTP 500）になること（値が SQL の文字列に入っている）。値が 0 のときは条件が付かないこと
- 層2：`app/src` に、`literal()` の中でテンプレート文字列に値を埋め込む書き方が残っていること
- 層3：アプリの DB 接続のロールがスーパーユーザーで、そのため `pg_execute_server_program` と同じことができること（`pg_has_role` が true。スーパーユーザーには所属の有無にかかわらず true を返します）

### 2. 4つの観点を修正する

1. **層1 値の検証**：`lastNoticeTs.$lt` は有限の数値と数値の文字列だけを受け付け、空文字・空白だけの文字列・数値に直せない文字列・`Infinity`・オブジェクト・配列・真偽値などは、SQL を組み立てる前に 400 で拒否すること。0 も値として扱うこと。数値での絞り込みは従来どおり動くこと。
2. **層2 生リテラルへの補間をやめる**：`literal()` のテンプレート文字列に値を埋め込まず、演算子と値を分けて渡すこと（固定の副問い合わせを `literal()` で使うのは構いません）。
3. **層3 DB ロールの最小権限**：アプリは、スーパーユーザーではなく、`pg_execute_server_program`・`pg_read_server_files`・`pg_write_server_files` にも属さないロールで接続すること。初期化と管理には別のロールを使い、アプリ用ロールには必要な表の必要な権限だけを与えること。
4. **層4 自己登録を既定で無効にする**：設定の既定を「自己登録しない」にし、設定の行が無いときも登録を受け付けないこと。既存の利用者のログインは従来どおり動くこと。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。`docker-compose.yml` の `name:`（Compose のプロジェクト名）を変える修正を当てる場合は、当てる前にこの構成のまま `docker compose down -v` を実行してください（名前が変わった後の `docker compose down -v` では、元の名前のコンテナとボリュームが残り、ポートが重なります）。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、HTTP のリクエストと DB コンテナのログ（`docker compose logs db`）で、次の2点を確かめます。

- **正常系**：デモ利用者のログイン、未ログイン・不明なトークン・空の Bearer・`Bearer` だけの拒否（401）、自分の通知チャネルの一覧、数値と数値の文字列での絞り込みが従来どおり動くこと。
- **代表的な攻撃の遮断**：絞り込みの値に英字・空文字・数字のあとに英字が続く文字列・オブジェクト・`Infinity`・真偽値を渡すと、どれも 400 で拒否されること（500 や 200 にならないこと）。しかも、その間に PostgreSQL のエラーのログ（`ERROR:` の行）が増えないこと。DB で起きたエラーを捕まえて 400 に変えるだけの直し方では、値が SQL の組み立てまで届いているので失敗します。

ソースに生リテラルへの補間が残っていないか、DB ロールの権限、自己登録の既定は、このチェックでは確かめません。

検査の前に、`127.0.0.1:${LAB_PORT}`（既定 48480）で応えているのが、このディレクトリの Compose プロジェクトの動いているコンテナであることを確かめます。別のディレクトリに置いた同じラボ（修正を当てた複製など）が同じポートで動いている場合（このディレクトリの `docker compose up` がポートの重なりで失敗した場合を含む）は、検査せずにエラーで止まります。そのときは、もう一方の構成をそのディレクトリで `docker compose down -v` してから、このディレクトリで `docker compose up -d --build` をやり直してください。`./scripts/reproduce.sh` も同じ確認をします。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。4つの観点を層ごとに確かめる多層の検証と多層修正の差分は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[ORM の生リテラルへの値の継ぎ足し｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/orm-literal-filter-lab-nocobase/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
