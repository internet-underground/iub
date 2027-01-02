use poise::CreateReply;
use serenity::all::CreateAttachment;

pub fn with_guide(reply: CreateReply) -> CreateReply {
    reply.attachment(CreateAttachment::bytes(
        include_bytes!("../USER_GUIDE.md").to_vec(),
        "IUB-guide.txt",
    ))
}

pub fn preparation(command: &str) -> String {
    let (folder, note, args, submit) = match command {
        "ca renew" => ("user", "先に `/ca list` で旧番号を確認。同じ鍵なら②を飛ばします。鍵変更時は①の user を user-2 など未使用の名前に変更してください。", "serial:旧番号 ", "同じ登録鍵ならそのまま完了。署名を求められたら次の返信のコマンドを実行し、`/verify signature:署名` を送信。"),
        "ca delegate" => ("delegate", "中間 CA 専用の別鍵を使います。申請後は Root CA 管理者の承認が必要です。", "", "次の返信のコマンドを実行し、`/ca delegate signature:署名` を送信。"),
        _ => ("user", "すでに申請用の CSR があれば④へ。登録済みの鍵の更新は `/ca renew`、再認証は `/verify` です。", "", "次の返信のコマンドを実行し、`/verify signature:署名` を送信。"),
    };
    format!(
        r#"**/{command} の手順**　まだ申請されていません。
{note}
**① 端末を開き、自分の OS の準備だけ実行**
Windows は <https://www.msys2.org/> を導入し「MSYS2 MSYS」で実行。更新で閉じたら開き直して続けます。
```sh
pacman -Syu
```
更新が終わってから
```sh
pacman -S --needed openssl coreutils
export HOME="$(cygpath -u "$USERPROFILE")"
```
Linux は自分の環境だけ。Ubuntu / Debian
```sh
sudo apt update && sudo apt install openssl coreutils
```
Fedora
```sh
sudo dnf install openssl coreutils
```
Arch
```sh
sudo pacman -Syu openssl coreutils
```
macOS は <https://brew.sh/ja/> 導入後にターミナルで実行
```sh
brew install openssl@3
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
```
全 OS 共通。同じ端末で続けます。
```sh
openssl version
D="$HOME/.iub/{folder}"
echo "$D"
```
**② 新しい鍵が必要な場合だけ**　パスフレーズを設定。既存フォルダーなら停止します。
```sh
(
set -eu
umask 077
mkdir -p "$HOME/.iub"
mkdir "${{D:?}}"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -aes-256-cbc -out "$D/user.key"
chmod 600 "$D/user.key"
openssl pkey -in "$D/user.key" -check -noout
)
```
**③ CSR 作成**　既存の request.csr は置き換わります。
```sh
(
set -eu
cd "${{D:?}}"
openssl req -new -sha384 -key user.key -subj '/' -out request.csr
openssl req -in request.csr -verify -noout
pwd
)
```
**④ Discord で送信**　表示された場所の request.csr だけを添付。CN と Discord ID の記載に同意する場合のみ送信してください。
`/{command} {args}csr:request.csr consent:true`
{submit}
**user.key・PIN・パスフレーズは送信禁止。** 保存先の開き方とエラー対処は添付参照。"#
    )
}

#[test]
fn preparation_fits_discord() {
    for cmd in ["ca issue", "ca renew", "ca delegate"] {
        let text = preparation(cmd);
        assert!(text.encode_utf16().count() <= 2000);
        assert!(text.contains(&format!("/{cmd} ")));
        assert!(text.contains("openssl genpkey") && text.contains("openssl req -new"));
        assert!(text.contains("csr:request.csr consent:true"));
        assert_eq!(text.contains("serial:旧番号"), cmd == "ca renew");
        assert_eq!(
            text.contains("/ca delegate signature:"),
            cmd == "ca delegate"
        );
    }
}
