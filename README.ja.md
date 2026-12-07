<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-dark.svg">
    <img alt="modeloath: Every model takes an oath. Verify every byte." src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-light.svg" width="760">
  </picture>
</p>

<!-- languages:start -->
<p align="center">
  <a href="README.md">English</a> |
  <a href="README.pt-BR.md">Português</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <b>日本語</b> |
  <a href="README.ko.md">한국어</a>
</p>
<!-- languages:end -->

<p align="center">
  <a href="https://github.com/pedroFurlaniQA/modeloath/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/pedroFurlaniQA/modeloath?style=flat&logo=github&label=stars"></a>
  <a href="https://pypi.org/project/modeloath/"><img alt="PyPI" src="https://img.shields.io/pypi/v/modeloath?logo=pypi&logoColor=white&label=pypi"></a>
  <a href="https://pepy.tech/projects/modeloath"><img alt="Downloads" src="https://img.shields.io/pepy/dt/modeloath?label=downloads"></a>
  <a href="https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml"><img alt="Test suite" src="https://img.shields.io/github/actions/workflow/status/pedroFurlaniQA/modeloath/ci.yml?branch=main&logo=githubactions&logoColor=white&label=test%20suite"></a>
  <a href="https://pypi.org/project/modeloath/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/modeloath?logo=python&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/pedroFurlaniQA/modeloath?label=license"></a>
  <a href="https://github.com/pedroFurlaniQA/modeloath/releases"><img alt="Releases signed with Sigstore" src="https://img.shields.io/badge/releases-signed%20with%20Sigstore-7d4cdb?logo=sigstore&logoColor=white"></a>
  <a href="https://github.com/astral-sh/ruff"><img alt="Ruff" src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json"></a>
</p>

<p align="center">
  <a href="#インストール">インストール</a> ·
  <a href="#任意のファイルやフォルダーをチェックする">ファイルをチェック</a> ·
  <a href="#クイックスタート">クイックスタート</a> ·
  <a href="#キーレス署名sigstore">キーレス署名</a> ·
  <a href="#テスト実行をゲートするpytest-プラグイン">pytest プラグイン</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">脅威モデル</a>
</p>

<p align="center">
  <img alt="ターミナル録画：modeloath が悪意あるチェックポイントを検出し、リリースに署名し、編集された1つのテンソルを特定し、pytest の実行をブロックし、プロジェクト自身のテストスイートが通る様子" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>モックアップではなく実録です。<a href="scripts/record_demo.py">scripts/record_demo.py</a> がすべてのコマンドを実行し、出力をそのまま描画しています。
  147 個のテンソルを持つモデルで 1 バイトを反転させるだけで、modeloath は該当するレイヤーを正確に特定します · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

> この文書は [English README](README.md) の翻訳です。内容に相違がある場合は、英語版が正本となります。

---

> **oath** /oʊθ/ *（英語：誓い）*：厳粛で拘束力のある約束。modeloath で封印されたすべてのモデルは誓いを持っています。どのバイトが承認されたのかを正確に記した署名付きの宣言で、誰でも検証できます。

**自分で作っていないファイルを開く、読み込む、あるいは配布する前に：それは安全か、そして承認されたものそのものか？**

`modeloath` は、ダウンロードを攻撃に変えてしまう仕掛けがファイルの中に潜んでいないかを、何も開かず、読み込まず、実行せずに調べます。さらに、ファイル群（モデル、データセット、リリース、納品物）を誰でも検証できる署名で封印するので、それらが誰かの承認したものとまったく同じであることが分かります。次の 4 つの問いに答えます。

| 問い | 方法 |
|---|---|
| **安全性**：このファイルを開いたり読み込んだりすると、コンピューターに害が及ぶか？ | pickle（シミュレーションのみで、unpickle は一切しません）、アーカイブ、Office 文書、PDF、Keras と ONNX のモデル、文書に偽装したプログラムの静的解析 |
| **プライバシー**：漏れてはならないものを含んでいないか？ | API キー、秘密鍵、決済カード番号、CPF を、決して表示することなく見つけ出します |
| **完全性**：1 バイトでも変更されたか？ | ファイルごと、テンソルごと、チャンクごとのストリーミング SHA-256 と、全体に対する RFC 6962 の Merkle ルート |
| **真正性**：誰がこれらのファイルを承認したか？ | 正規化マニフェストに対する Ed25519 署名、または ID（個人や CI ワークフロー）に紐づく Sigstore のキーレス署名 |

### 誰のためのツールか

- **開発者と ML エンジニア**：インターネットからモデル、チェックポイント、データセットを取得する人。pickle ベースの形式（`.pt`、`.pkl`、`.ckpt`、`.bin`、`.joblib`）は読み込むとコードを実行します。`check` は `torch.load` より先にそれを教えてくれます。
- **QA チームとテストチーム**：テストや評価がどのデータとどの重みで実行されたのか、そして実行中に何も変わらなかったことを、データそのものをマシンの外に出さずに証明しなければならない人。
- **バイブコーダー。** AI アシスタントがパッケージ、モデル、サンプルファイルをダウンロードし、あなたはそれが取ってきたものを実行します。`modeloath check` は、自分では確認する時間のないそのひと目を代わりに担います。
- **ファイルを受け取るすべての人**：クライアントからの zip、メールの添付ファイル、共有ドライブ。開く前にチェックしましょう。

なぜ両方が必要なのでしょうか？**同じファイルが危険なファイルでもありうる**からです。チェックサムや署名が証明するのは手元にあるのがどのバイトかであって、そのバイトが安全であることではありません。公開されたものとまったく同じモデルでも、読み込めばコードを実行することがあります。modeloath は中身*と*封印の両方をチェックします。

### 約束ではなく証拠

| 主張 | 根拠 |
|---|---|
| Linux、macOS、Windows で動作する | [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml) が、push のたびに Python 3.10 と 3.12 の 3 つの OS でスイートを実行します |
| 検出できると言っているものを検出できる | 350 以上のテスト：NIST SHA-256 ベクター、プロパティベースのビット反転、悪意ある pickle とそれを隠すための手口、偽造署名、台帳の書き換え（[詳細](#テスト)） |
| GitHub Action は改ざんで確実に失敗する | CI が[デモ評価セット](examples/demo-release)の回答を 1 つ改ざんし、アクションが失敗することを要求します |
| キーレス署名は本物の Sigstore で動作する | CI ジョブが push のたびに自身の OIDC ID で署名し、誤った ID と改ざんされたファイルが拒否されることを要求します |
| modeloath は自身の封印を信頼している | すべてのリリースは CI 上で modeloath によって封印されます。[ご自身で検証できます](#modeloath-リリースを検証する) |
| 上のデモは本物である | [scripts/record_demo.py](scripts/record_demo.py) が実際のコマンドから録画しています。実行して比べてみてください |

## インストール

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Linux、macOS、Windows 上の Python 3.10 以降に対応します。必須の依存関係は `cryptography` のみです。

## 任意のファイルやフォルダーをチェックする

```bash
modeloath check ./downloads
```

```
modeloath check downloads  (4 files)

  DANGER   invoice.pdf.exe
           double extension: looks like a .pdf file but is a .exe program
  DANGER   model.pkl
           imports posix.system, which can run code or touch files/network when loaded
  CAREFUL  notes.txt
           contains an AWS access key: anyone who gets this file can use it
  OK       config.json
           Nothing suspicious found.

  SEAL     No seal here, so there is no way to tell whether these are the files
             someone approved.
           Whoever publishes them can add one with: modeloath seal downloads

  VERDICT  DO NOT USE: do not open, load, run or extract these files.
           modeloath looks for known tricks without opening or running anything. It
             is not an antivirus.
```

何も開かず、unpickle せず、展開せず、実行しません。フォルダーに封印がある場合は、承認者の鍵（`--pubkey`、または `--cert-identity` と `--cert-oidc-issuer`）を渡すと、`check` はファイルが承認されたものであることも証明します。`--json` は機械可読な結果を返し、`--strict` を指定すると CAREFUL の項目も失敗扱いになります。

検出対象：

| 手口 | 例 | 結果 |
|---|---|---|
| モデルファイルに隠されたコード | `os.system`、`eval`、`subprocess` などをインポートする pickle、PyTorch、joblib（圧縮されたものも含む）、レガシーなチェックポイント。NumPy のオブジェクト配列。Keras の `Lambda` レイヤー | DANGER |
| 別物に偽装したプログラム | `invoice.pdf.exe`、名前に含まれる右から左への上書き文字、実は Windows、Linux、macOS のプログラムである `.jpg` や `.csv`、`.txt` という名前の pickle | DANGER |
| 危険なアーカイブ | 展開するとフォルダーの外に出る zip や tar のエントリ（zip slip）、フォルダー外を指すリンク、内部のプログラム | DANGER |
| ツールを壊すアーカイブ | zip 爆弾、重複したエントリ名、パスワード保護されたエントリ | CAREFUL |
| アクティブな文書 | Office マクロ（VBA）、PDF の JavaScript。PDF の起動アクション | CAREFUL、DANGER |
| 他のファイルを読み込むモデル | モデルフォルダーの外を指す ONNX の外部データ | DANGER |
| 漏れてはならないデータ | AWS、GitHub、OpenAI、Anthropic、Google、Hugging Face、Slack、Stripe のキー、秘密鍵、決済カード番号（Luhn でチェック）、CPF（チェックディジットで確認） | CAREFUL、表示はしない |

> **アンチウイルスではありません。** modeloath はファイル形式に含まれる既知の手口を見分けるものであり、シグネチャや振る舞いによってマルウェアを検出するものではありません。「既知の問題なし」は安全の証明ではなく、封印されたファイルの信頼性は、それを承認した人の信頼性を超えません。[脅威モデル](docs/THREAT_MODEL.md)を参照してください。

## クイックスタート

```bash
# 1. 署名用の鍵ペアを作成します（MODELOATH_KEY_PASSPHRASE を設定すると暗号化されます）
modeloath keygen --out-dir keys

# 2. 承認者：モデルリリースのハッシュ計算、スキャン、署名を行います
modeloath seal ./release --key keys/modeloath.key

# 3. テストマシン / CI：ファイルを使う前に検証します
modeloath verify ./release --pubkey keys/modeloath.pub
```

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (5 files checked)
    modified : data/train.csv
  findings  : 1 info
RESULT: FAIL
```

`scan` は `check` と同じ検出結果を、従来の技術的な形式で出力します。

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## モデルの変更箇所を特定する

safetensors ファイルは、ファイル全体のハッシュと同じ読み取りの中で、**テンソルごと**（ヘッダーを含む）にもハッシュされます。変更があった場合、`verify` は異なるテンソルを正確に示します。

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

これにより、「チェックポイントが壊れている」という漠然とした状況が、「17 番目のレイヤーの MLP の重みが書き換えられた」という具体的な事実に変わります。原因は、不良コピー、ディスク上のビット反転、あるいは誰かが意図的に 1 つのレイヤーを編集したことのいずれかです。名前が変更されたテンソルや挿入されたテンソルは `(removed)` / `(new)` として、編集されたヘッダーは `<header>` として表示されます。

4 MiB を超えるその他のファイル（`--chunk-mib` で変更でき、`0` を指定すると両方とも無効になります）は、代わりにチャンクごとに 1 つのハッシュが計算されるため、`verify` は少なくともどのバイト範囲が変更されたかを示せます。

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## 機密ファイル（HMAC）

顧客 ID 1 件のような小さく推測しやすいファイルの通常の SHA-256 は、候補をすべてハッシュすることで逆引きできてしまいます。そうしたファイルを機密として指定すると、代わりに**秘密鍵による HMAC-SHA256** が使われます。

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

マニフェストに保存されるのは HMAC と鍵の公開フィンガープリント（`hmac_key_id`）だけです。そのため、誤った鍵で検証した場合は、すべてのファイルが変更されたと表示されるのではなく、鍵が違うことが通知されます。機密ファイルはチャンクハッシュされません。チャンクごとの通常のハッシュは、HMAC が守っている情報を漏らしてしまうためです。[あるテスト](tests/test_hmac.py)がこの攻撃を示しています。総当たりでは、SHA-256 からは CPF を復元できますが、HMAC からは復元できません。

## キーレス署名（Sigstore）

長期間使う秘密鍵は、あらゆる署名運用で最も弱い部分です。漏洩する可能性があり、ローテーションが必要で、検証者全員が公開鍵のコピーを持たなければなりません。`--sigstore` を使えば、鍵はまったく不要です。

```bash
pip install "modeloath[sigstore]"

# GitHub Actions（permissions: id-token: write）では、ワークフロー自身の ID が使われます。
# ノート PC では、ブラウザでのログイン（Google、GitHub、Microsoft）で本人であることを証明します。
modeloath seal ./release --sigstore

# 鍵ファイルの代わりに ID を信頼する
modeloath verify ./release \
  --cert-identity https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

仕組み：Sigstore の認証局（Fulcio）が、新しい鍵ペアを OIDC の ID に紐づける約 10 分間有効な証明書を発行します。マニフェストはその鍵で署名され、署名は Sigstore の公開透明性ログ（Rekor）に記録されます。マニフェストのエンベロープにはバンドル全体が含まれます。`verify` は証明書チェーン、ログの包含証明、署名を検証したうえで、証明書の ID と発行者が指定されたものと完全に一致することを要求します。

これにより、「誰がこのモデルを承認したのか？」という問いの答えが、「`approver.key` を持っていた誰か」ではなく、監査可能な「`acme/models` の `main` 上のリリースワークフロー」になります。台帳（`modeloath ledger verify`）も同じ `--cert-identity` オプションを受け付け、`watch` と pytest プラグイン（`--modeloath-cert-identity`、`--modeloath-cert-oidc-issuer`）も同様です。

> **プライバシー：** 署名者の ID（個人の場合はメールアドレス）は**公開**ログに書き込まれます。これが問題になる場合は、CI ワークフローかチーム用アカウントから署名してください。

## 長時間の実行を監視する

`verify` が確認できるのは、ある一瞬の状態だけです。学習は何時間も続くため、途中でデータセットが差し替えられて元に戻された場合、実行前後のチェックはどちらも通ってしまいます。`watch` は検証を行ったあと、コマンドの実行中も監視を続けます。

```bash
modeloath watch data/ --pubkey keys/approver.pub --kill-on-change \
    --ledger evidence/runs.jsonl --run-key keys/runner.key -- python train.py
```

```
watch data: 12 files verified; watching every 2.0s until python train.py
!! 14:02:31 modified data/train-00003.parquet
   14:02:45 restored data/train-00003.parquet
command was terminated because the artifacts changed
RESULT: FAIL (1 file(s) deviated during the run: data/train-00003.parquet)
```

一度でも逸脱したファイルは、元に戻されても実行を失敗のままにします。`--kill-on-change` は最初の逸脱でジョブを停止します。指定しない場合、ジョブは最後まで実行され、modeloath は `1` を返します。それ以外の場合、modeloath はコマンド自身の終了コードを返します。`--ledger` を指定すると、すべてのイベントが署名付きの実行レポートに記録されます。

サイズと更新時刻をポーリングし、変更があったものだけを再ハッシュします。追加の依存関係は不要で、変更通知が信頼できないネットワークファイルシステムでも動作します。制限事項は[脅威モデル](docs/THREAT_MODEL.md)に記載しています。

### 終了コード（CI ゲート用）

| コード | 意味 |
|---|---|
| `0` | 署名が有効で、すべてのファイルが一致している（`check`：既知の問題なし、または `--strict` なしで CAREFUL の項目のみ） |
| `1` | ファイルが変更、追加、または削除された（`scan`、`check`：危険なコンテンツが見つかった） |
| `2` | 署名が無効、または信頼されていない鍵で署名されている |
| `3` | 使用方法のエラー（鍵がない、マニフェストが不正、封印が拒否された） |

`--json` は機械可読なレポートを出力します。`--summary-file PATH` は Markdown 形式のサマリーも追記します（例：`$GITHUB_STEP_SUMMARY`）。

## テスト実行をゲートする（pytest プラグイン）

modeloath をインストールすると、pytest プラグインが登録されます。封印済みのディレクトリを指定するまでは、何もしません。

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **テストが始まる前に**、`--modeloath-verify` で指定したすべてのディレクトリが検証されます。1 つでも失敗すると pytest は停止し、テストは 1 件も実行されません。
2. **実行後に**、ディレクトリがもう一度検証されます。*テストの実行中に*ファイルが変更された場合、すべてのテストが通っていてもセッションは失敗となります。
3. **`--modeloath-ledger` を指定すると**、署名付きの実行レポートがエビデンス台帳に追記されます。拒否された実行も記録されます。

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

同じ設定は `pytest.ini`（`modeloath_verify`、`modeloath_pubkey`、`modeloath_ledger`、`modeloath_run_key`）からも指定できます。`modeloath_manifests` フィクスチャは検証済みのマニフェストをテストに渡すため、結果がどのアーティファクトで実行されたのかを正確に引用できます。

## エビデンス台帳

各実行レポートには、アーティファクト（マニフェストのハッシュ、Merkle ルート、署名者）、実行の前後で検証に成功したかどうか、テスト件数、マシン、時刻が記録されます。レポートには（承認者とは別の）**ランナーの鍵**で署名され、直前のエントリのハッシュも保存されるため、台帳はハッシュチェーンになります。

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

過去のエントリを編集、削除、または並べ替えると、その時点以降のチェーンが壊れます。編集した 1 つのエントリに署名し直しても役に立ちません。*次の*エントリは依然として元のエントリを指しているからです。後続のエントリをすべて書き直す、あるいは最新のエントリを削除するといった操作は、ランナーの手が届かない場所に保存した先頭ハッシュと照合する（`--expect-head`）ことでしか検出できません。

## GitHub Action

```yaml
- uses: pedroFurlaniQA/modeloath@v1
  with:
    directory: models/release
    pubkey: keys/approver.pub

# or, for a release sealed keylessly by a workflow:
- uses: pedroFurlaniQA/modeloath@v1
  with:
    directory: models/release
    cert-identity: https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main
    cert-oidc-issuer: https://token.actions.githubusercontent.com
```

ディレクトリが署名済みマニフェストと一致しない場合、ジョブは失敗し、結果はジョブサマリーに表示されます。入力値は環境変数を通じてシェルに渡され、スクリプト内で `${{ }}` として展開されることはありません。そのため、細工されたディレクトリ名からコマンドを注入することはできません。

このリポジトリ自身もこれを利用しています。[CI](.github/workflows/ci.yml) は封印済みの[デモリリース](examples/demo-release)を検証し、**評価セットの回答を 1 つ改ざんして、アクションが失敗することを要求し**、pytest ゲートの背後で[サンプル評価](examples/test_demo_eval.py)を実行します。push のたびに、**キーレス**ジョブがワークフロー自身の OIDC ID でデモを封印し、CLI とアクションの両方で検証し、異なる ID と改ざんされたファイルが拒否されることを要求します。デモは[使い捨ての鍵](examples/make_demo.py)で封印され、その秘密鍵は破棄されているため、誰も再署名できません。

## 仕組み

```
approver                          test machine / CI
--------                          -----------------
modeloath seal ./release               modeloath verify ./release --pubkey modeloath.pub
  for each file:                    1. check the signature: Ed25519 against the trusted
                                       key, or Sigstore bundle against the trusted identity
    sha256 (streamed) + tensor or   2. validate every path (no "..", no absolute paths)
      chunk hashes, or HMAC         3. recompute the Merkle root
    kind: model/dataset/other
    static safety scan              4. list files on disk: added / removed
  merkle root (RFC 6962)            5. size check, then digest: modified
  refuse if a file is dangerous        (exact tensors, or chunk byte ranges)
  sign canonical JSON (Ed25519      6. show findings recorded at seal time
    or Sigstore keyless)
  -> modeloath.manifest.json
```

特に説明しておきたい設計上の判断を挙げます。

- **ドメイン分離された Merkle ツリー。** （Certificate Transparency と同様に）リーフと内部ノードに異なるプレフィックスを使うため、リーフを内部ノードとして偽装することはできません。各リーフはファイルの*パス*とそのハッシュを結びつけているので、2 つのファイルの内容を入れ替えても検出されます。
- **除外設定にも署名される。** `--exclude` パターンは署名付きマニフェストの中に保存されます。検証側はコマンドラインからの除外指定を受け付けないため、検証時に仕込まれたファイルを隠すことはできません。
- **シンボリックリンクもトラバーサルも許可しない。** シンボリックリンクとジャンクションは拒否され、署名が有効であってもマニフェストのパスは検証されます。
- **pickle スキャナーは unpickle しない。** pickle マシンのスタックをオペコード単位でシミュレートするため、`STACK_GLOBAL` は直前に現れた文字列からではなく、実際にスタック上にある値（文字列、メモ、`DUP`）から解決されます。ストリームは上限のある単位で読み込み（巨大な引数は読み込まずにスキップします）、zlib、gzip、bz2、xz の圧縮を展開し、PyTorch の zip チェックポイントや連続したレガシー pickle にも追従します。壊れたバイトより前に現れたインポートも報告されます。ローダーは失敗する前にそれらを実行してしまうからです。読み込み時に名前が計算される callable、開けない圧縮形式、上限を超えたストリームは、「不明」ではなく危険と判定されます。既知の ML 用 callable（`torch._utils._rebuild_tensor_v2`、`collections.OrderedDict` など）は許可され、`os`、`subprocess`、`builtins.eval` などは危険として検出されます。それ以外は警告になります。
- **名前はデータであり、決して命令ではない。** 表示される署名者は、署名の検証に使われた信頼済みの鍵または ID であり、マニフェストが名乗る名前ではありません。ファイル名やアーカイブのエントリ名は、端末制御文字や右から左への文字をエスケープして表示されます。
- **スキップされるのは使用中のマニフェストだけ。** マニフェストのような名前を持つそれ以外のファイルは、他のファイルと同様にハッシュされ、報告されます。
- **秘密情報を argv に出さない。** 鍵のパスフレーズは `MODELOATH_KEY_PASSPHRASE` から読み込まれ、シェル履歴に残るフラグでは渡しません。

`modeloath` が何を防ぎ、何を防がないのかについては、[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) を参照してください。

## テスト

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

スイート（350 以上のテスト）がカバーする内容は次のとおりです。

- **NIST FIPS 180-2 の SHA-256 ベクター**。`a` を 100 万個並べたメッセージを含み、ブロック境界をまたぐチャンクサイズでストリーミングします。
- **改ざんシナリオ：** 変更、同一サイズでの変更、追加、削除、名前変更されたファイル。ファイルとマニフェストのハッシュの両方を編集する攻撃者。信頼されていない鍵。偽造された鍵 ID。拡大された除外設定。有効に署名されたマニフェスト内でのパストラバーサル。
- **悪意あるチェックポイント：** pickle プロトコル 0、2、4、5、PyTorch の zip アーカイブ内、連結されたレガシー pickle 内の `os.system` ペイロード。不正な、あるいは重複した safetensors ヘッダー。
- **スキャナーをすり抜ける手口：** スタックから取り除かれるおとりの文字列、メモから取り出される、または読み込み時に計算される callable、`__dunder__` 属性のチェーン、壊れたバイトより前や、ヘッダーのない 2 つ目の pickle 内に置かれたペイロード、巨大なパディング、圧縮された joblib ファイル、`.txt` という名前のプロトコル 0 の pickle、深くネストした JSON ヘッダー、ネストした NumPy のオブジェクト dtype。
- **コンテンツチェック：** 偽装したプログラム、二重拡張子、右から左への文字を含む名前、zip slip、リンク、zip 爆弾、重複したエントリ、tar のトラバーサル、Office マクロ、PDF のアクション、Keras の `Lambda` レイヤー、ONNX の外部データ、読み取りブロックをまたいで分割された秘密情報（いずれも表示はしません）。Hypothesis があらゆるファイル名でランダムなバイトを与え、何もクラッシュしないことを証明します。
- **信頼できないテキスト：** 偽造された署名者名、マニフェストの名前で仕込まれたファイル、アーカイブのエントリ名に含まれる端末エスケープシーケンス、ダッシュで始まる名前のディレクトリ。
- **プロパティベーステスト（Hypothesis）：** 任意のファイル内容に対し、任意の 1 ビットを反転させると必ず検出されます。
- **内部 pytest セッション（`pytester`）経由の pytest プラグイン：** 改ざんされたリリースはすべてのテストをブロックし、信頼されていない署名者は拒否され、実行中にデータセットを編集するテストはセッションを失敗させ、拒否された実行も完了した実行も台帳に記録されます。
- **台帳への攻撃：** 編集、再署名、削除、並べ替え、挿入されたエントリ、誤った鍵、`--expect-head` の有無それぞれでの末尾の切り詰め。
- **チャンクの特定：** 隣接する、または離れた位置にある変更チャンク、切り詰め、破損した safetensors ヘッダー、編集されたテンソルの特定。さらに Hypothesis によるプロパティとして、任意のファイルサイズと任意の反転バイトに対し、報告されるチャンクとバイト範囲がそのバイトを含むこと。
- **HMAC モード：** マニフェスト内のどこにも機密コンテンツの通常ハッシュが存在しないこと、鍵がない場合と誤っている場合、総当たり攻撃のデモ。
- **テンソルの特定：** バイトが変わったときにモデルのすべてのテンソルが名指しされること、2 つのテンソルの同時変更、編集されたヘッダー、名前変更・挿入されたテンソル、safetensors ではなくなったファイル。さらに Hypothesis によるプロパティとして、任意のテンソルレイアウトと任意の反転バイトに対し、そのバイトを含むテンソルだけが報告されること。
- **キーレス署名：** 偽の Sigstore（同じ ID ルールを適用するローカル CA）で全体の流れをカバーします。誤った ID、誤った発行者、偽造された ID クレーム、編集されたマニフェスト、キーレスのマニフェストと鍵ベースの信頼の相互利用、キーレスの台帳、CLI とプラグインのオプションが対象です。本物の Sigstore を使った往復テストは、ワークフロー自身の ID で CI 上で実行されます。
- **リポジトリのファイル：** CI ワークフローとアクションは YAML としてパースできなければならず、キーレスジョブは OIDC トークンを取得できなければならず、アクションの入力をシェルスクリプト内で展開してはなりません。
- **watch モード：** 変更、同一サイズでの変更、追加、削除、更新されたが内容は同じ、変更後に元に戻されたファイル。実行中にデータセットを編集する実際の子プロセス、`--kill-on-change`、終了コードの伝播、封印が壊れているために開始されないコマンド。

## modeloath リリースを検証する

modeloath は自身のリリースを自分で封印します。[リリースワークフロー](.github/workflows/release.yml)は wheel と sdist をビルドし、自身の GitHub ID でキーレス署名し、検証したうえで、`modeloath-release.manifest.json` を GitHub リリースに添付します。`dist/` にダウンロードしたファイルを確認するには、次のようにします。

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.4.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## ロードマップ

- [x] 検証に失敗したら実行をブロックする `pytest` プラグインと GitHub Action
- [x] マニフェスト、テスト結果、マシン、時刻を結びつけ、実行をまたいでハッシュチェーンされた署名付き実行レポート
- [x] テスト実行後の再検証（実行中の変更はセッションを失敗にする）
- [x] `watch` モード：長時間の学習や評価の実行中に発生する変更を検出
- [x] 大きなファイルのどのバイトが変更されたかを特定するチャンクごとのハッシュ
- [x] 変更された safetensors のテンソルを正確に名指しするテンソルごとのハッシュ
- [x] 通常のハッシュでは総当たりされかねない、小さくエントロピーの低い機密ファイル向けの HMAC モード
- [x] Sigstore によるキーレス署名（OIDC ID、短命な証明書、公開透明性ログ）
- [ ] 台帳の先頭を透明性ログにアンカーし、`--expect-head` なしでも削除された末尾を検出できるようにする
- [ ] 鮮度ポリシー：指定した期間より古いマニフェスト、または確認済みの最新より古いマニフェストを拒否する

## コントリビュート

Issue やプルリクエストを歓迎します。[CONTRIBUTING.md](CONTRIBUTING.md) をご覧ください。改ざんされたファイルを `verify` にすり抜けさせる方法を見つけましたか？[SECURITY.md](SECURITY.md) の手順に従って、非公開で報告してください。変更点は [CHANGELOG.md](CHANGELOG.md) に記載しています。

## ライセンス

[MIT](LICENSE)
