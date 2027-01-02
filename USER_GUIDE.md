# IUB 利用者ガイド

初回は 1〜5 を順に進めます。Discord に送るのは「request.csr」と、後で表示される署名の文字列だけです。秘密鍵 user.key、パスフレーズ、PIN は管理者にも渡さないでください。Bot の発行用鍵や Root CA の鍵は使いません。

## 1. OpenSSL を入れる

お使いの OS の欄だけ実行します。コード枠の中をコピーしてください。

### Windows 10 / 11（64 ビット）

1. https://www.msys2.org/ から公式インストーラーを入手し、既定の場所にインストールします。
2. スタートメニューで「MSYS2 MSYS」を開きます。以降のコマンドはすべてこの画面で実行します。PowerShell、コマンドプロンプトには貼らないでください。
3. 次を実行し、更新を確認されたら Y を入力します。画面が閉じたら同じ端末を開き直し、更新がなくなるまで繰り返します。

```sh
pacman -Syu
```

次に [OpenSSL](https://packages.msys2.org/package/openssl) を入れます。

```sh
pacman -S --needed openssl coreutils
```

保存場所は自分専用の Windows ユーザーフォルダー配下にします。毎回、端末を開いた直後に次を実行してください。

```sh
export HOME="$(cygpath -u "$USERPROFILE")"
```

### Linux

Ubuntu / Debian

```sh
sudo apt update && sudo apt install openssl coreutils
```

Fedora / RHEL

```sh
sudo dnf install openssl coreutils
```

Arch Linux

```sh
sudo pacman -Syu openssl coreutils
```

### macOS

「ターミナル」を開きます。Homebrew がなければ https://brew.sh/ja/ の導入コマンドと、完了時の Next steps を実行してください。

```sh
brew install openssl@3
```

端末を開くたびに次を実行すると [Homebrew 版](https://formulae.brew.sh/formula/openssl@3) を優先できます。

```sh
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
```

### 全 OS 共通の確認

```sh
openssl version
command -v od tr
echo "$HOME"
```

OpenSSL 3 以降と od、tr の場所を確認します。Windows では HOME が /c/Users/自分の名前 などになっていることを確認します。以後は一般ユーザーで実行します。

## 2. 暗号化した利用者用秘密鍵を作る（新しい鍵が必要なときだけ）

自分だけが読めるローカルのホーム配下に保存します。共有 PC、共有フォルダー、クラウド同期先、Git の作業場所、ダウンロードフォルダーは避けてください。Windows はフォルダーのプロパティの「セキュリティ」で他の一般ユーザーが読めないことを確認します。

```sh
D="$HOME/.iub/user"
```

次のブロックをまとめて実行します。保存先が既にあると mkdir で停止します。既存の鍵を消さないでください。

```sh
(
  set -eu
  umask 077
  mkdir -p "$HOME/.iub"
  mkdir "${D:?先に保存先を指定してください}"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -aes-256-cbc -out "$D/user.key"
  chmod 600 "$D/user.key"
  openssl pkey -in "$D/user.key" -check -noout
)
```

新しい長いパスフレーズを 2 回、確認用にもう 1 回入力します。画面に文字が出ないのは正常です。Key is valid を確認します。パスフレーズはパスワード管理アプリなどに保管し、暗号化済みの鍵も別の安全な媒体にバックアップします。紛失しても Bot で復元できません。

## 3. CSR（証明書の申請ファイル）を作る

同じ端末で続けます。開き直した場合は 1 の端末設定と 2 の D の指定をもう一度行います。鍵生成は繰り返しません。

```sh
(
  set -eu
  umask 077
  cd "${D:?保存先を指定してください}"
  openssl req -new -sha384 -key user.key -subj '/' -out request.csr
  openssl req -in request.csr -noout -verify -subject
  pwd
)
```

verify OK を確認します。再実行すると request.csr は置き換わります。名前を指定する場合は '/' を '/CN=Alice' のように変更できます。空なら Discord 表示名を使用します。UID は Discord が提供する ID に固定されます。

Windows でフォルダーを開く

```sh
explorer.exe "$(cygpath -w "$D")"
```

macOS で開く

```sh
open "$D"
```

Linux デスクトップで開く

```sh
xdg-open "$D"
```

## 4. Discord で申請して署名する

1. 対象サーバーで /ca issue を選択。csr に request.csr だけを添付します。拡張子を表示し、user.key を選んでいないことを確認してください。CN と Discord ID が証明書に入ることに同意したら consent を true にして送信します。
2. Bot の本人限定返信の②で鍵のパスを指定し、同じ端末で③の署名コマンドを実行します。自分が開始した申請の返信だけを使用してください。別の保存先を選んだ場合はコマンドの鍵のパスを合わせます。
3. 鍵のパスフレーズを端末に入力します。出力された長い英数字 1 行だけをコピーします。
4. 10 分以内に /verify の signature 欄に貼り付けて送信します。serial は空欄です。署名は 1 回限りです。
5. 返信の証明書を鍵と同じフォルダーに保存し、シリアル番号も控えてください。例として user.crt と名付けた場合は次で内容を確認できます。

```sh
openssl x509 -in "$D/user.crt" -noout -subject -issuer -serial -dates
```

## 5. 更新・再認証・管理者 CA

- 通常操作は追加署名不要です。自分の証明書は /ca list で確認できます。
- 同じ登録鍵で更新する場合は有効期限内に 3 の CSR を用意し、/ca renew に旧シリアル番号、CSR、consent を指定します。同じ鍵の最新証明書なら追加署名は不要です。
- 鍵変更は D="$HOME/.iub/user-2" など新しい保存先を指定し、2 の生成ブロックから実行します。/ca renew 後は新しい鍵で署名します。返信コマンド内の .iub/user を .iub/user-2 に変更してください。以後の再認証にもその鍵を使います。
- 再認証は /verify を実行し、登録解除済みなら有効な本人の serial を指定します。返信のコマンドで署名し、もう一度 /verify の signature 欄で送ります。
- 管理者 CA 申請は専用の別鍵を使います。D="$HOME/.iub/delegate" として 2 の生成ブロックと 3 を実行し、/ca delegate で csr と consent を送信します。署名は /ca delegate の signature 欄に送ります。発行には Root CA 管理者の承認が必要です。

## 困ったとき

- command not found → 1 の端末とインストールを確認します。
- File exists → 保存先が既にあります。既存鍵を使う場合は 3 へ進み、新規作成なら別の D を指定します。
- Could not open file → 次のコマンドで保存先とファイル名を確認します。秘密鍵の中身は表示しないでください。

```sh
ls -la "${D:?保存先を指定してください}"
```

- bad decrypt → パスフレーズ、入力言語、Caps Lock を確認します。
- CSR エラー → P-384 の PKCS#10（PEM または DER）を使います。RSA、P-256、証明書、秘密鍵、複数ファイルの連結は受け付けません。
- 使用済みの鍵 → 新規発行での再利用は禁止です。本人の更新なら /ca renew、再認証なら /verify を使います。
- 署名不一致・時間切れ → 申請からやり直します。最新の返信だけを使い、CSR と同じ鍵で署名します。署名待ちに引数なしの /verify を実行すると別の確認が始まる場合があります。
- 秘密鍵を送ってしまった・紛失した → すぐ管理者に連絡し、該当証明書を /ca revoke で失効させ、新しい鍵を作ります。送信メッセージの削除だけでは安全になりません。
