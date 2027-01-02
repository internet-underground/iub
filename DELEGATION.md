# 管理者用中間 CA の申請と失効

## 境界と準備

Bot は申請と状態を管理します。中間 CA の署名と Root CRL の更新は Root CA 管理者が隔離した環境で行います。Bot に Root 秘密鍵やその保管場所を設定しないでください。Bot 用の中間 CA と申請者の中間 CA はいずれも Root 直下です。

- Bot 側は `IUB_DELEGATION_DIR` に専用の非公開ディレクトリを用意します。Bot と信頼できる受け渡し担当者だけにアクセスを許可します。CSR には秘密情報や challengePassword を含めないでください。申請管理のため CSR 全体と署名を DB に保持します。
- Root 側は `cargo build --release --example root_admin` で作成した独立実行ファイルと `examples/root-admin.cnf` を使用します。Bot からこのツールを呼び出す処理はありません。Root 側だけで `IUB_ROOT_KEY` に既存鍵の絶対パスを指定します。
- OpenSSL の正規の Root CA 管理ディレクトリに `root.pem`、`root-admin.cnf`、既存の台帳 `index`、`serial`、`crlnumber`、`newcerts/`、承認履歴用 `approved/` が必要です。既存の台帳とカウンターを維持し、他の CA 処理と同時実行しないでください。空の別台帳で CRL を再生成すると過去の失効情報が失われます。この構成に合わない CA では手順を適用する前に運用環境との整合を確認してください。
- 発行プロファイルは critical CA:TRUE、pathlen:1、critical keyCertSign と cRLSign、SKI、AKI です。Root に pathlen 制約がある場合は 2 以上が必要です。Root 側で日数を 1〜365 から指定し、Root の残存期間を超える申請は拒否します。

## 申請者の操作

1. 認証済みの Server Owner、またはDiscord Administrator 権限を持つメンバー（管理者ロール ID を設定した場合はそのロールも必要）が、`/ca delegate csr:申請ファイル consent:true` を実行します。鍵は P-384 で、秘密鍵を端末から送信しません。
2. `IUB:delegate:` から始まる行を改行なしで端末で署名します。設定時間内（既定 10 分）に `/ca delegate signature:DER署名の16進表記` を実行します。通常認証と独立した一回限りの検証です。
3. `/ca delegate request:申請番号` で自分の状態を確認し、発行後の証明書を取得します。引数を省略すると最新の申請を表示します。通常の `/ca revoke` は管理者 CA を失効しません。

## Root CA 管理者の承認

Bot は申請時と署名提出時に Discord API でロールを再確認し、同期処理では各巡回の後に 30 秒待ちます。認証と権限が有効な申請の `<ID>.json` を更新します。権限を確認できない場合は承認用ファイルを取り下げます。

申請番号、Guild、UID、CN、対象鍵、現在の権限を確認し、**Bot 管理下の最新ファイルだけを、送信元と完全性を確認できる経路で** Root 側へ移します。申請者から直接届いた JSON は受け付けません。利用者の署名はロール確認時刻を保証しません。ツールは Discord に接続せず、Bot から受け取った確認時刻を信頼します。時計を同期し、確認から 60 秒を超えたら最新ファイルを再取得します。

明示的に承認する場合だけ Root 側で次のコマンドを実行します。引数の UID はシェルの予約変数を避けて `DISCORD_ID` としています。

```sh
root_admin approve "$REQUEST_ID" "$GUILD_ID" "$DISCORD_ID" "$DAYS"
```

ツールは CSR と保有確認署名を再検証し、申請番号ごとの承認履歴を作成します。同じ申請番号に対する再実行は拒否します。失敗した場合も、台帳と履歴を照合してから対応してください。署名済みの `approved/<ID>/certificate.pem` を Bot 側へ `<ID>.pem` として原子的に配置します。Bot は署名・発行者・公開鍵・UID・CN・用途・制約・期限を照合します。権限喪失後に届いた証明書は失効待ちにします。

## 権限喪失と Root CRL

管理者資格の喪失または脱退を検出すると、未発行の申請は `cancelled`、発行済みは `revoke_pending` になります。権限の再付与で復活しません。監視を続けるため、発行済み CA がある間は受け渡しディレクトリを維持してください。

1. Bot 側の `<ID>.revoke.pem` を監視し、発見したら Root 側に同名で移します。管理者が対象を確認して次の操作を実行します。

   ```sh
   root_admin revoke "$REQUEST_ID"
   ```

2. ツールは承認履歴との一致を確認し、正規台帳で失効させ、完全 CRL `root.crl.next` を署名して対象の掲載を検証します。失効理由は Bot の監査記録に残し、CRL には理由コードを付けません。
3. Root CA 管理者が新しい完全 CRL を配布先に公開し、Bot の `IUB_ROOT_CRL` も原子的に置き換えます。Bot は有効な Root 署名と対象シリアルの掲載を確認してから `revoked` にします。署名・配布が完了するまで外部の検証者には失効が伝わりません。付属設定の CRL 有効期間は 1 日です。失効がなくても期限前に更新します。
