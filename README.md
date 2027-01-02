# Internet Underground Bot (IUB)

Negira / Kazuhiro Tokumoto

Rust、Tokio、SQLite、ローカルの Serenity 0.12.5 と Poise 0.7.1 を使用する Discord Bot です。1 プロセス、1 Guild、1 つの Bot 専用発行 CA を単位に運用します。

**証明書を申請する方へ**　[Windows・Linux・macOS の導入から署名まで](USER_GUIDE.md) を参照してください。登録前でも対象 Guild の `/guide` で同じ手順書を取得できます。

## 取得とビルド

最近の安定版 Rust と Cargo、C コンパイラ、OpenSSL 3.0 以降の開発ライブラリを用意します。SQLite は同梱版です。テストには OpenSSL CLI も必要です。

```sh
git clone --recurse-submodules https://github.com/internet-underground/iub.git
cd iub
git submodule update --init --recursive
cargo build --locked --release --bin iub
```

既に取得済みの場合はリポジトリ内でサブモジュールの更新から始めます。Serenity は SOCKS5 対応のローカルソースです。Poise はリポジトリが指定するコミットを使います。

## 環境変数と旧設定からの移行

[.env.example](.env.example) に全項目と設定例があります。実行ディレクトリで初回だけ次の操作を行い、Guild ID と実際のパスを設定してください。

```sh
umask 077
test -e .env || cp .env.example .env
chmod 600 .env
```

- 同名のプロセス環境変数が `.env` より優先されます。全項目を環境から渡す場合、ファイルは不要です。Bot トークンはサービスの秘密情報管理機能から `DISCORD_TOKEN` に注入できます。ログやコマンド引数に含めないでください。
- ファイルは 1 行 1 項目の `KEY=value` 形式です。行頭の `#` はコメントで、値全体を単一または二重引用符で囲めます。変数展開、行末コメント、`export`、重複・未知の項目には対応しません。相対パスはプロセスの作業ディレクトリ基準です。本番には絶対パスを推奨します。
- 旧 `iub.json` の読み込みは廃止しました。既存の Guild・ロール ID、CA と DB のパス、更新・失効設定を対応する環境変数に移してください。特に `IUB_DATABASE` は既存 DB を指定してください。別名で起動すると失効履歴のない新しい DB が作られます。
- `IUB_DELEGATION_DIR` と `IUB_GATEWAY_PROXY` は任意です。管理者 CA を運用中は受け渡しディレクトリを維持してください。既存の公開同意を有効にする場合は `IUB_ALLOW_PUBLIC_CERTIFICATES=true` を明示します。例の `false` では第三者の検索・閲覧・取得を停止し、本人の設定は保持します。
- 設定変更は再起動で反映します。非秘密設定の変更時には保留中の署名チャレンジを破棄します。運用ログは標準エラーに出力し、監査記録はログレベルに関係なく保存します。

## Discord の設定

1. Discord Developer Portal でアプリケーションと Bot を用意し、Server Members Intent を有効にします。対象 Guild に `bot` と `applications.commands` のスコープで導入します。
2. Discord の開発者モードで対象サーバーの ID をコピーして `DISCORD_GUILD_ID` に設定します。ほかの ID は空欄または省略できます。
   - 所有者は自動取得します。`DISCORD_OWNER_ID` を指定すると、起動時に実際の所有者との一致を確認します。
   - 管理者は Discord の Administrator 権限で判定します。`DISCORD_ADMINISTRATOR_ROLE_ID` を指定した場合、所有者以外はそのロールも必要です。
   - `DISCORD_MODERATOR_ROLE_ID` を省略すると Moderator を区別しません。指定するロールは対象 Guild の通常ロールを使ってください。
3. `DISCORD_TOKEN` には `Bot ` 接頭辞を付けずに指定します。起動時に REST で Bot、Guild、Owner、ロールを確認します。接続後、このアプリの対象 Guild 内のコマンド一覧を登録し直します。
4. Gateway プロキシが必要なら `IUB_GATEWAY_PROXY` に `socks5h://127.0.0.1:1080` などを指定します。`socks5h` はプロキシ側、`socks5` はローカル側で名前解決します。Discord REST と添付取得にはこの Gateway 設定は適用されません。

## CA ファイルの配置

管理者が事前に用意する鍵・証明書は以下の 3 点です。**Root CA の秘密鍵は隔離された管理環境に保管し、Bot の実行ユーザーから一切アクセスできないようにします。** Bot 用の設定項目はありません。

| 環境変数 | ファイル | 条件 |
|---|---|---|
| `IUB_ROOT_CA_CERT` | Root CA 公開証明書 | PEM 1 枚、自己署名、CA:TRUE、keyCertSign、cRLSign |
| `IUB_ISSUER_CERT` | Bot 専用中間 CA 公開証明書 | PEM 1 枚、Root 直下、CA:TRUE、pathlen:0、keyCertSign、cRLSign |
| `IUB_ISSUER_KEY` | 上記の中間 CA の既存秘密鍵 | IUB_CA_ALGORITHM と一致する鍵。暗号化なしの PEM または DER |

公開証明書には `.crt`、秘密鍵には `.key` など用途が分かるファイル名を使ってください。Bot は証明書と鍵を生成・上書きしません。秘密鍵はリポジトリ外でサービスアカウントだけが読み取れるようにし、Unix では所有者を確認してモード `0400` などを指定します。公開証明書も Bot には読み取りのみを許可してください。未対応の方式や鍵の不一致は起動エラーになります。別方式への自動切替はありません。

### 中間 CA の署名方式

`IUB_CA_ALGORITHM` は Bot が利用者証明書と中間 CA の CRL に使う署名方式です。既定の `ECDSA_P384_SHA384` に加え、以下のいずれか 1 つを指定できます。例は `IUB_CA_ALGORITHM=ML_DSA_65` です。表の OpenSSL 名も指定できます。

| 系列 | OpenSSL 名 |
|---|---|
| ML-DSA | `ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87` |
| SLH-DSA SHA2 | `SLH-DSA-SHA2-128s`、`SLH-DSA-SHA2-128f`、`SLH-DSA-SHA2-192s`、`SLH-DSA-SHA2-192f`、`SLH-DSA-SHA2-256s`、`SLH-DSA-SHA2-256f` |
| SLH-DSA SHAKE | `SLH-DSA-SHAKE-128s`、`SLH-DSA-SHAKE-128f`、`SLH-DSA-SHAKE-192s`、`SLH-DSA-SHAKE-192f`、`SLH-DSA-SHAKE-256s`、`SLH-DSA-SHAKE-256f` |

耐量子署名には [ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)・[SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/) を提供する OpenSSL 3.5 以降を使います。CLI と Bot がリンクする libcrypto の両方を確認してください。証明書の利用先でも署名検証に対応する必要があります。Root の署名方式は独立です。利用者と管理者申請の CSR・保有確認は従来の P-384 のままで、チェーン全体の耐量子性は保証されません。

1. 検証環境で下記を実行します。最後の行は一時ディレクトリで試験用の中間 CA 鍵を作成し、全 15 方式で発行・失効リストの署名と検証を試します。Bot 起動時に鍵を生成する処理はありません。
2. 選択した方式の発行鍵と、それに対応する Root 直下の中間 CA 証明書を管理者が事前に用意します。Root 秘密鍵はオフラインのまま維持します。
3. 既存環境では先に下記の DB 移行・旧 CRL 配布の計画を立てます。既存の DB と監査 DB は旧中間 CA に紐付いています。設定だけの差し替えはできません。新 CA 用 CRL の出力先も旧 CA と分けます。
4. 設定反映後に `/ca status` で署名方式を確認します。

```sh
openssl version
openssl list -signature-algorithms
sh tests/offline.sh --pq
```

### 失効リスト

- `IUB_ROOT_CRL` は Root CA 管理者が配布する署名済みの完全 CRL（PEM）です。起動前に配置し、次回更新時刻より前に管理者が原子的に差し替えます。Bot は起動時と証明書検証時に再読込し、発行者、署名、更新時刻、中間 CA の失効を確認します。
- `IUB_ISSUER_CRL` は中間 CA が署名する CRL の出力先です。初回は未作成で構いません。起動時と `IUB_CRL_REFRESH_SECONDS` ごとに DB から生成し、一時ファイルを経由して置き換えます。例は 3,600 秒で、有効期間は最長 1 日です。DB の失効は直ちに認証に反映され、ファイルの反映は次回更新時です。`/ca crl` はその時点の DB から生成します。
- 入力と出力は別のパスを指定してください。Bot は Root CRL を署名・ダウンロードしません。管理者用 CA の申請・失効は [管理手順](DELEGATION.md) を参照してください。

## 起動とデータ管理

```sh
umask 077
./target/release/iub
```

DB、監査ログ、CRL、委任用の親ディレクトリは必要に応じて作成します。サービスアカウントが作成できないシステム領域では事前に保存先を用意します。設定、必須ファイル、CA チェーン、鍵、Root CRL、SQLite、Discord の検証に失敗すると、エラーを表示して終了します。トークン、PIN、秘密鍵の内容は診断に含めません。

- `IUB_DATABASE` にユーザー、証明書、認証、失効、監査履歴などを保存します。`IUB_AUDIT_LOG` は別の SQLite ファイルです。過去の監査記録も取り込み、以後は同じトランザクションで `records` に記録します。例として `sqlite3 -readonly /var/log/iub/audit.sqlite3 'SELECT * FROM records ORDER BY id DESC LIMIT 20;'` で直近の記録を確認できます。
- バックアップ前にサービスを停止し、両 DB と関連ファイル、委任管理ファイルを一緒に退避します。復元時は Guild と発行 CA が一致する組み合わせを使用してください。過去のバックアップを戻す場合は失効履歴の欠落がないことを確認します。初回移行時は有効な旧セッションを引き継ぎ、旧チャレンジを破棄します。
- 利用者の証明書は有効なうちに `/ca renew` で更新します。Bot 中間 CA の更新は、停止とバックアップの後に管理者が実施します。DB は Guild と中間 CA 証明書の SHA-256 に紐付いており、同じ鍵でも証明書の差し替えには移行が必要です。自動ローテーションは未実装です。旧 CA の失効情報・CRL 配布を維持する移行計画を用意し、DB の紐付けを手動で削除しないでください。

## トラブルシューティング

| 症状 | 確認箇所 |
|---|---|
| 未設定・形式不正 | 作業ディレクトリ、空のプロセス環境変数、ID の重複、アルゴリズム名 |
| CA 検証失敗 | システム時刻、PEM 形式、Root 署名、Basic Constraints、Key Usage、SKI・AKI、鍵ペア |
| Root CRL エラー | Root 発行の最新の完全 CRL、署名、nextUpdate、中間 CA の失効状態 |
| SQLite・CRL 出力失敗 | 親ディレクトリの権限と容量、入出力の重複、別 CA の既存ファイル、DB の紐付け |
| Discord 接続失敗 | トークン、REST 到達性、Guild 参加、実際の所有者とロール、Intent、Gateway プロキシ |

## 証明書の名前

CSR に CN が 1 件あれば採用します。未指定・空文字のときは Discord のグローバル表示名を使い、表示名もなければユーザー名を使います。Guild のニックネームは使いません。複数の CN、64 文字超、前後の空白、制御文字、不正な文字や双方向制御文字などは拒否します。CN は本人の識別や権限判定には使いません。UID は必ず Discord User ID を使用します。CSR の UID や要求拡張は採用しません。

通常の `/ca issue` と `/ca renew` は管理者でも CA:FALSE 固定です。管理者用の中間 CA は [Root CA 管理手順](DELEGATION.md) に従って別途申請します。

## 利用方法

### 初回登録

CSR を送信すると、本人限定の返信に端末の開き方、鍵の指定方法、今回専用の署名コマンド、Discord への提出方法が順に表示されます。

Discord で **`/ca issue`** を選び、自分の P-384 CSR を添付し、CN と Discord UID の記載に同意する場合は **`consent:true`** で送信します。返信のコマンドで署名し、10 分以内に `/verify` の `signature` 欄に署名だけを貼り付けると、発行と登録が完了します。返信から証明書とシリアル番号を保存してください。`days` は省略できます。既定は 365 日、上限は 365 日かつ CA 期限内です。

- 添付は PKCS#10 CSR（PEM または DER、設定上限は最大 16 KiB）だけです。秘密鍵・PIN や Bot 用の issuer.csr は送らないでください。
- Bot は CSR 署名を検証し、Discord ID・公開鍵・用途に紐付いた使い捨てチャレンジで秘密鍵の所持を確認します。
- 登録済み・失効済みの鍵と CA 用の鍵で新規申請はできません。起動時に既存の証明書と管理者 CA 申請から公開鍵の履歴を取り込みます。以前の発行・更新待ちチャレンジは破棄されます。

### 更新と再認証

- 更新には `/ca renew` で自分の有効な証明書番号と CSR を指定します。現在の登録鍵で同じ鍵の最新証明書を更新する場合のみ追加署名は不要です。鍵を変更する場合は新しい鍵で署名し、`/verify` で提出してください。更新後は新証明書へ認証を引き継ぎます。
- 通常操作には Discord ID と登録状態を使います。登録証明書の失効・期限切れ・Guild 脱退で認証は無効になります。明示的な再認証は `/verify` で開始します。登録が解除された場合は `/verify serial:番号` で有効な本人の証明書を指定します。
- 新規発行・鍵変更・再認証・中間 CA 申請では、本人限定の返信に署名用コマンドが表示されます。Windows は MSYS2 MSYS、Linux・macOS はターミナルで実行します。出力を `/verify`（中間 CA は `/ca delegate`）の signature 欄に貼り付けます。詳しくは [利用者ガイド](USER_GUIDE.md) を参照してください。

### 閲覧・管理

- `/info` の public はプロフィールの名前と UID、`/ca inspect` の public は個別の証明書全体と失効状態の公開を制御します。ともに初期状態は非公開です。公開先は Guild 内の認証済みメンバーです。証明書の公開にはサーバー側の許可も必要です。`/ca search` はユーザー指定、`/ca list` は本人用です。ページは 0 から始まります。
- `/ca download` で PEM または DER を取得し、`/ca verify` で登録済み証明書を検証します。`/ca revoke` で失効すると紐づく認証も無効になります。
- `/ca root`、`/ca chain`、`/ca crl`、`/ca status` で CA 情報を確認します。ここで取得する CRL は Bot 専用中間 CA のもので、要求時に署名され、公開同意にかかわらず全失効シリアルと失効日時を含みます。氏名や UID は CRL に記載しません。

## オフライン検証

```sh
cargo fmt --check
cargo check
cargo clippy --all-targets --no-deps -- -D warnings
cargo test
sh tests/offline.sh
```

最後のスクリプトは OpenSSL CLI と Cargo キャッシュ内の rustls 0.22.4 と rustls-webpki 0.102.8 の公開テスト資材を利用します。通常スキップする CA 結合テストを含め、Discord に接続せず検証します。テスト専用に中間 CA と利用者で同じ公開済みテスト鍵を使い、CSR の CA 要求が無視されることも確認します。テスト資材を運用に使わないでください。
