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
  <a href="README.ja.md">日本語</a> |
  <b>한국어</b>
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
  <a href="#설치">설치</a> ·
  <a href="#어떤-파일이나-폴더든-검사하기">파일 검사</a> ·
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#키-없는-서명-sigstore">키 없는 서명</a> ·
  <a href="#테스트-실행-차단하기-pytest-플러그인">pytest 플러그인</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">위협 모델</a>
</p>

<p align="center">
  <img alt="터미널 녹화: modeloath이 악성 체크포인트를 탐지하고, 릴리스를 봉인하고, 수정된 텐서 하나를 정확히 짚어 내고, pytest 실행을 차단한 뒤, 프로젝트 자체 테스트 스위트가 통과하는 과정" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>목업이 아닌 실제 녹화입니다. <a href="scripts/record_demo.py">scripts/record_demo.py</a>가 모든 명령을 직접 실행하고 출력된 결과를 그대로 렌더링합니다.
  147개 텐서로 이루어진 모델에서 바이트 하나만 뒤집혀도 modeloath은 정확한 레이어를 짚어 냅니다 · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

> 이 문서는 [영문 README](README.md)를 번역한 것입니다. 내용이 서로 다를 경우 영문 버전이 우선합니다.

---

> **oath** /oʊθ/ *(영어: 맹세)*: 엄숙하고 구속력 있는 약속. modeloath로 봉인된 모든 모델은 맹세를 지닙니다. 정확히 어떤 바이트가 승인되었는지를 밝힌 서명된 선언이며, 누구나 검증할 수 있습니다.

**직접 만들지 않은 파일을 열거나, 로드하거나, 배포하기 전에: 이 파일은 안전한가, 그리고 승인된 바로 그 파일인가?**

`modeloath`은 아무것도 열거나 로드하거나 실행하지 않고, 다운로드를 공격으로 바꿔 놓는 수법이 파일 안에 숨어 있는지 살펴봅니다. 또한 파일 묶음(모델, 데이터셋, 릴리스, 납품물)을 누구나 검증할 수 있는 서명으로 봉인하므로, 그 파일들이 누군가 승인한 바로 그 파일인지 알 수 있습니다. 다음 네 가지 질문에 답합니다.

| 질문 | 방법 |
|---|---|
| **안전성**: 이 파일을 열거나 로드하면 내 컴퓨터가 해를 입을 수 있는가? | pickle(시뮬레이션만 하며 unpickle은 절대 하지 않음), 아카이브, Office 문서, PDF, Keras 및 ONNX 모델, 문서로 위장한 프로그램에 대한 정적 분석 |
| **개인정보**: 유출되어서는 안 되는 것을 담고 있는가? | API 키, 개인 키, 결제 카드 번호, CPF를 찾아내되 절대 출력하지 않음 |
| **무결성**: 바이트가 하나라도 바뀌었는가? | 파일별, 텐서별, 청크별 스트리밍 SHA-256 + 전체 집합에 대한 RFC 6962 Merkle 루트 |
| **진위**: 누가 이 파일들을 승인했는가? | 정규화된 매니페스트에 대한 Ed25519 서명, 또는 신원(사람 또는 CI 워크플로)에 묶인 Sigstore 키 없는 서명 |

### 누구를 위한 도구인가

- **개발자와 ML 엔지니어**: 인터넷에서 모델, 체크포인트, 데이터셋을 가져오는 사람. pickle 기반 형식(`.pt`, `.pkl`, `.ckpt`, `.bin`, `.joblib`)은 로드할 때 코드를 실행합니다. `check`는 `torch.load`보다 먼저 이를 알려 줍니다.
- **QA 및 테스트 팀**: 테스트나 평가가 어떤 데이터와 어떤 가중치로 실행되었는지, 그리고 실행 중에 아무것도 바뀌지 않았음을 증명해야 하면서도 데이터 자체는 머신 밖으로 내보낼 수 없는 사람.
- **바이브 코더.** AI 어시스턴트가 패키지, 모델, 샘플 파일을 대신 내려받고, 여러분은 그것이 가져온 것을 실행합니다. `modeloath check`는 여러분이 직접 확인할 시간이 없는 그 한 번의 점검을 대신해 줍니다.
- **파일을 받는 모든 사람**: 고객이 보낸 zip, 이메일 첨부 파일, 공유 드라이브. 열기 전에 검사하세요.

왜 두 가지가 모두 필요할까요? **같은 파일이 바로 위험한 파일일 수 있기** 때문입니다. 체크섬이나 서명은 여러분이 가진 바이트가 무엇인지를 증명할 뿐, 그 바이트가 안전하다는 것은 증명하지 못합니다. 모델이 게시된 것과 정확히 같으면서도 로드할 때 코드를 실행할 수 있습니다. modeloath은 내용*과* 봉인을 모두 검사합니다.

### 말이 아닌 증거

| 주장 | 근거 |
|---|---|
| Linux, macOS, Windows에서 동작 | [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml)가 push마다 세 운영체제에서 Python 3.10과 3.12로 테스트 스위트를 실행 |
| 탐지한다고 말한 것을 실제로 탐지 | 350개 이상의 테스트: NIST SHA-256 벡터, 속성 기반 비트 반전, 악성 pickle과 이를 숨기는 수법, 위조 서명, 원장 재작성 ([자세히](#테스트)) |
| GitHub Action이 변조 시 실제로 실패 | CI가 [데모 평가 세트](examples/demo-release)의 정답 하나를 오염시키고 액션이 실패해야 통과하도록 요구 |
| 키 없는 서명이 실제 Sigstore에서 동작 | CI 작업이 push마다 자체 OIDC 신원으로 봉인한 뒤, 잘못된 신원과 변조된 파일이 거부되는지 확인 |
| modeloath은 자신의 봉인을 신뢰 | 모든 릴리스는 CI에서 modeloath로 봉인됩니다. [직접 검증해 보세요](#modeloath-릴리스-검증) |
| 위의 데모는 진짜 | [scripts/record_demo.py](scripts/record_demo.py)가 실제 명령으로 녹화합니다. 직접 실행해서 비교해 보세요 |

## 설치

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Linux, macOS, Windows에서 Python 3.10 이상이 필요합니다. 필수 의존성은 `cryptography` 하나뿐입니다.

## 어떤 파일이나 폴더든 검사하기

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

아무것도 열거나, unpickle하거나, 압축을 풀거나, 실행하지 않습니다. 폴더에 봉인이 있다면 승인자의 키(`--pubkey`, 또는 `--cert-identity`와 `--cert-oidc-issuer`)를 전달하세요. 그러면 `check`가 파일이 승인된 그 파일이라는 것까지 증명합니다. `--json`은 기계가 읽을 수 있는 결과를 내고, `--strict`를 지정하면 CAREFUL 항목도 실패로 처리합니다.

찾아내는 것:

| 수법 | 예 | 결과 |
|---|---|---|
| 모델 파일에 숨긴 코드 | `os.system`, `eval`, `subprocess` 등을 임포트하는 pickle, PyTorch, joblib(압축된 것 포함) 및 레거시 체크포인트, NumPy 객체 배열, Keras `Lambda` 레이어 | DANGER |
| 다른 것으로 위장한 프로그램 | `invoice.pdf.exe`, 이름 속의 오른쪽에서 왼쪽 재정의 문자, 실제로는 Windows, Linux, macOS 프로그램인 `.jpg`나 `.csv`, `.txt`라는 이름의 pickle | DANGER |
| 위험한 아카이브 | 압축을 풀 때 폴더 밖으로 빠져나가는 zip 또는 tar 항목(zip slip), 폴더 밖을 가리키는 링크, 내부에 든 프로그램 | DANGER |
| 도구를 망가뜨리는 아카이브 | zip 폭탄, 중복된 항목 이름, 암호로 보호된 항목 | CAREFUL |
| 능동형 문서 | Office 매크로(VBA), PDF JavaScript; PDF 실행(launch) 동작 | CAREFUL; DANGER |
| 다른 파일을 읽는 모델 | 모델 폴더 밖을 가리키는 ONNX 외부 데이터 | DANGER |
| 유출되어서는 안 되는 데이터 | AWS, GitHub, OpenAI, Anthropic, Google, Hugging Face, Slack, Stripe 키, 개인 키, 결제 카드 번호(Luhn 검사), CPF(검증 숫자 확인) | CAREFUL, 절대 출력하지 않음 |

> **백신 프로그램이 아닙니다.** modeloath은 파일 형식 속에 있는 알려진 수법을 알아볼 뿐, 시그니처나 행위를 기반으로 악성코드를 탐지하지 않습니다. "알려진 문제 없음"은 안전하다는 증명이 아니며, 봉인된 파일은 그것을 승인한 사람만큼만 신뢰할 수 있습니다. [위협 모델](docs/THREAT_MODEL.md)을 참고하세요.

## 빠른 시작

```bash
# 1. 서명용 키 쌍 생성 (MODELOATH_KEY_PASSPHRASE를 설정하면 암호화됨)
modeloath keygen --out-dir keys

# 2. 승인자: 모델 릴리스를 해시하고, 스캔하고, 서명
modeloath seal ./release --key keys/modeloath.key

# 3. 테스트 머신 / CI: 파일을 사용하기 전에 검증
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

`scan`은 `check`와 같은 탐지 결과를 이전의 기술적인 형식으로 보여 줍니다.

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## 모델이 변경된 위치 찾기

모든 safetensors 파일은 전체 파일 해시와 같은 읽기 과정에서 **텐서 단위로도**(헤더 포함) 해시됩니다. 하나라도 바뀌면 `verify`가 달라진 텐서를 정확히 알려 줍니다.

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

덕분에 "체크포인트가 손상되었다"가 "17번 레이어의 MLP 가중치가 변경되었다"로 구체화됩니다. 복사 오류, 디스크의 비트 반전, 또는 누군가 의도적으로 레이어 하나를 수정한 경우일 수 있습니다. 이름이 바뀌었거나 삽입된 텐서는 `(removed)` / `(new)`로, 수정된 헤더는 `<header>`로 표시됩니다.

4 MiB보다 큰 다른 파일(`--chunk-mib`로 변경, `0`이면 두 기능 모두 비활성화)은 대신 청크마다 해시를 하나씩 만들므로, `verify`가 적어도 어느 바이트 범위가 바뀌었는지는 알려 줄 수 있습니다.

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## 민감한 파일 (HMAC)

고객 ID 하나처럼 작고 예측 가능한 파일의 일반 SHA-256은 가능한 모든 후보를 해시해 보는 방식으로 역산될 수 있습니다. 이런 파일을 민감 파일로 지정하면 **비밀 키를 사용하는 HMAC-SHA256**이 대신 적용됩니다.

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

매니페스트에는 HMAC과 키의 공개 지문(`hmac_key_id`)만 저장되므로, 잘못된 키를 가진 검증자는 모든 파일이 수정된 것으로 보이는 대신 키가 틀렸다는 안내를 받습니다. 민감 파일은 청크 해시를 만들지 않습니다. 청크별 일반 해시는 HMAC이 보호하려는 정보를 유출하기 때문입니다. [테스트 하나](tests/test_hmac.py)가 이 공격을 보여 줍니다. 전수 대입으로 SHA-256에서는 CPF를 복원할 수 있지만 HMAC에서는 불가능합니다.

## 키 없는 서명 (Sigstore)

오래 쓰는 개인 키는 모든 서명 체계에서 가장 약한 고리입니다. 유출될 수 있고, 주기적으로 교체해야 하며, 모든 검증자가 공개 키 사본을 가지고 있어야 합니다. `--sigstore`를 사용하면 키 자체가 필요 없습니다.

```bash
pip install "modeloath[sigstore]"

# In GitHub Actions (permissions: id-token: write) the workflow's own identity is used.
# On a laptop, a browser login (Google, GitHub or Microsoft) proves who you are.
modeloath seal ./release --sigstore

# Trust an identity instead of a key file
modeloath verify ./release \
  --cert-identity https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

동작 방식은 이렇습니다. Sigstore의 인증 기관(Fulcio)이 새로 만든 키 쌍을 OIDC 신원에 묶어 약 10분간 유효한 인증서를 발급하고, 매니페스트는 이 키로 서명되며, 서명은 Sigstore의 공개 투명성 로그(Rekor)에 기록됩니다. 매니페스트 봉투에는 번들 전체가 담깁니다. `verify`는 인증서 체인, 로그 포함 증명, 서명을 확인한 뒤, 인증서의 신원과 발급자가 지정한 값과 정확히 일치하는지 요구합니다.

그래서 "이 모델은 누가 승인했는가?"에 대한 답이 "`approver.key`를 가진 아무나"가 아니라 "`acme/models`의 `main` 브랜치 릴리스 워크플로"가 되며, 이는 감사할 수 있습니다. 원장(`modeloath ledger verify`)도 같은 `--cert-identity` 옵션을 받고, `watch`와 pytest 플러그인(`--modeloath-cert-identity`, `--modeloath-cert-oidc-issuer`)도 마찬가지입니다.

> **개인정보 안내:** 서명자의 신원(개인의 경우 이메일 주소)은 **공개** 로그에 기록됩니다. 이것이 문제가 된다면 CI 워크플로나 팀 계정으로 서명하세요.

## 장시간 실행 감시

`verify`는 한 시점만 확인합니다. 학습은 몇 시간씩 이어지고, 중간에 데이터셋을 바꿨다가 되돌려 놓으면 실행 전후 검사는 둘 다 통과해 버립니다. `watch`는 먼저 검증한 다음, 명령이 실행되는 동안 계속 감시합니다.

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

한 번이라도 어긋난 파일이 있으면 나중에 복원되더라도 실행은 실패로 남습니다. `--kill-on-change`는 첫 이탈 시점에 작업을 중단시키며, 이 옵션이 없으면 작업은 끝까지 실행되고 modeloath은 `1`을 반환합니다. 그 외의 경우 modeloath은 명령 자체의 종료 코드를 반환합니다. `--ledger`를 지정하면 모든 이벤트가 서명된 실행 보고서에 기록됩니다.

`watch`는 크기와 수정 시각을 폴링하고 건드려진 파일만 다시 해시합니다. 추가 의존성이 없고, 변경 알림이 신뢰하기 어려운 네트워크 파일 시스템에서도 동작합니다. 한계는 [위협 모델](docs/THREAT_MODEL.md)에 정리되어 있습니다.

### 종료 코드 (CI 게이트용)

| 코드 | 의미 |
|---|---|
| `0` | 서명이 유효하고 모든 파일이 일치 (`check`: 알려진 문제 없음, 또는 `--strict` 없이 CAREFUL 항목만 있음) |
| `1` | 파일이 수정, 추가 또는 삭제됨 (`scan`, `check`: 위험한 내용 발견) |
| `2` | 서명이 유효하지 않거나 신뢰할 수 없는 키로 서명됨 |
| `3` | 사용 오류 (키 누락, 잘못된 매니페스트, 봉인 거부) |

`--json`은 기계가 읽을 수 있는 보고서를 출력하며, `--summary-file PATH`는 마크다운 요약도 함께 덧붙입니다(예: `$GITHUB_STEP_SUMMARY`).

## 테스트 실행 차단하기 (pytest 플러그인)

modeloath을 설치하면 pytest 플러그인이 등록됩니다. 봉인된 디렉터리를 지정하기 전까지는 아무 동작도 하지 않습니다.

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **테스트가 시작되기 전에** `--modeloath-verify`로 지정한 모든 디렉터리를 검사합니다. 하나라도 실패하면 pytest가 중단되고 테스트는 하나도 실행되지 않습니다.
2. **실행이 끝난 뒤** 디렉터리를 다시 검증합니다. *테스트가 실행되는 동안* 바뀐 파일이 있으면, 모든 테스트가 통과했더라도 세션은 실패 처리됩니다.
3. **`--modeloath-ledger`를 지정하면** 거부된 실행을 포함해 서명된 실행 보고서가 증거 원장에 추가됩니다.

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

같은 설정을 `pytest.ini`에서도 사용할 수 있습니다(`modeloath_verify`, `modeloath_pubkey`, `modeloath_ledger`, `modeloath_run_key`). `modeloath_manifests` 픽스처는 테스트에 검증된 매니페스트를 제공하므로, 결과가 어떤 아티팩트로 실행되었는지 정확히 인용할 수 있습니다.

## 증거 원장

각 실행 보고서에는 아티팩트(매니페스트 해시, Merkle 루트, 서명자), 실행 전후의 검증 여부, 테스트 개수, 머신, 시각이 기록됩니다. 보고서는 승인자와는 별개인 **러너의 키**로 서명되고 이전 항목의 해시를 함께 저장하므로, 원장은 해시 체인이 됩니다.

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

과거 항목을 수정, 삭제하거나 순서를 바꾸면 그 지점부터 체인이 깨집니다. 수정한 항목 하나만 다시 서명해도 소용이 없습니다. *다음* 항목이 여전히 원본을 가리키기 때문입니다. 이후의 모든 항목까지 다시 쓰거나 가장 최근 항목들을 제거하는 경우는, 러너가 손댈 수 없는 곳에 보관한 헤드 해시와 비교해야만(`--expect-head`) 탐지할 수 있습니다.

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

디렉터리가 서명된 매니페스트와 일치하지 않으면 작업이 실패하고, 결과는 작업 요약에 표시됩니다. 입력값은 스크립트 안에서 `${{ }}` 확장을 거치지 않고 항상 환경 변수를 통해 셸에 전달되므로, 조작된 디렉터리 이름으로 명령을 주입할 수 없습니다.

이 저장소는 스스로 이 액션을 사용합니다. [CI](.github/workflows/ci.yml)는 봉인된 [데모 릴리스](examples/demo-release)를 검증하고, **평가 세트의 정답 하나를 오염시킨 뒤 액션이 실패해야 통과하도록 요구하며**, pytest 게이트 뒤에서 [예제 평가](examples/test_demo_eval.py)를 실행합니다. push마다 **키 없는** 작업이 워크플로 자체의 OIDC 신원으로 데모를 봉인하고, CLI와 액션으로 검증한 다음, 다른 신원과 변조된 파일이 거부되는지 확인합니다. 데모는 개인 키를 폐기한 [일회용 키](examples/make_demo.py)로 봉인되었으므로 아무도 다시 서명할 수 없습니다.

## 동작 방식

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

짚고 넘어갈 만한 설계 결정은 다음과 같습니다.

- **도메인 분리된 Merkle 트리.** 리프와 내부 노드는 (Certificate Transparency와 마찬가지로) 서로 다른 접두사를 사용하므로, 리프를 내부 노드로 위장할 수 없습니다. 각 리프는 파일 *경로*를 해시와 결합하므로, 두 파일의 내용을 맞바꾸는 것도 탐지됩니다.
- **제외 목록도 서명됩니다.** `--exclude` 패턴은 서명된 매니페스트 안에 저장됩니다. 검증자는 명령줄로 전달된 제외 항목을 절대 받아들이지 않으므로, 검증 시점에 심어 둔 파일을 숨길 수 없습니다.
- **심볼릭 링크 금지, 경로 탐색 금지.** 심볼릭 링크와 정션은 거부되며, 서명이 유효하더라도 매니페스트의 경로는 검증됩니다.
- **pickle 스캐너는 절대 unpickle하지 않습니다.** pickle 머신의 스택을 오피코드 하나하나 시뮬레이션하므로, `STACK_GLOBAL`은 마지막에 나타난 문자열이 아니라 실제로 스택에 있는 값(문자열, 메모, `DUP`)으로 해석됩니다. 스트림은 크기가 제한된 조각 단위로 읽고(거대한 인자는 로드하지 않고 건너뜀), zlib, gzip, bz2, xz 압축을 열며, PyTorch zip 체크포인트와 연달아 이어 붙은 레거시 pickle도 따라갑니다. 손상된 바이트보다 앞에 나온 임포트도 보고합니다. 로더는 실패하기 전에 이미 그것들을 실행하기 때문입니다. 이름이 로드 시점에 계산되는 콜러블, 열 수 없는 압축, 한도를 넘는 스트림은 "알 수 없음"이 아니라 위험으로 판정됩니다. 알려진 ML 콜러블(`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict` 등)은 허용하고, `os`, `subprocess`, `builtins.eval` 등은 위험으로 표시하며, 그 밖의 것은 경고로 처리합니다.
- **이름은 데이터일 뿐, 결코 지시가 아닙니다.** 표시되는 서명자는 매니페스트가 주장하는 이름이 아니라, 서명을 검증할 때 기준으로 삼은 신뢰할 수 있는 키 또는 신원입니다. 파일 이름과 아카이브 항목 이름은 터미널 제어 문자와 오른쪽에서 왼쪽 문자를 이스케이프하여 출력합니다.
- **건너뛰는 것은 사용 중인 매니페스트뿐입니다.** 매니페스트처럼 이름 붙은 다른 파일은 나머지 파일과 똑같이 해시되고 보고됩니다.
- **비밀 값은 argv에 두지 않습니다.** 키 암호문은 `MODELOATH_KEY_PASSPHRASE`에서 읽으며, 셸 히스토리에 남을 수 있는 플래그로는 받지 않습니다.

`modeloath`이 무엇을 방어하고 무엇을 방어하지 못하는지는 [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)를 참고하세요.

## 테스트

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

테스트 스위트(350개 이상)는 다음을 다룹니다.

- **NIST FIPS 180-2 SHA-256 벡터**: 100만 개의 `a` 메시지를 포함하며, 블록 경계를 가로지르는 청크 크기로 스트리밍합니다.
- **변조 시나리오:** 수정, 크기가 같은 수정, 추가, 삭제, 이름 변경된 파일, 파일과 매니페스트 해시를 모두 고치는 공격자, 신뢰할 수 없는 키, 위조된 키 ID, 넓혀진 제외 목록, 유효하게 서명된 매니페스트 안의 경로 탐색.
- **악성 체크포인트:** pickle 프로토콜 0, 2, 4, 5의 `os.system` 페이로드, PyTorch zip 아카이브 내부와 이어 붙은 레거시 pickle 안의 페이로드, 잘못되었거나 겹치는 safetensors 헤더.
- **스캐너를 피해 가려는 수법:** 스택에서 꺼내 버리는 미끼 문자열, 메모에서 가져오거나 로드 시점에 계산되는 콜러블, `__dunder__` 속성 체인, 손상된 바이트 앞이나 헤더 없는 두 번째 pickle에 숨긴 페이로드, 거대한 패딩, 압축된 joblib 파일, `.txt`라는 이름의 프로토콜 0 pickle, 깊게 중첩된 JSON 헤더, 중첩된 NumPy 객체 dtype.
- **내용 검사:** 위장한 프로그램, 이중 확장자, 오른쪽에서 왼쪽 문자를 쓴 이름, zip slip, 링크, zip 폭탄, 중복 항목, tar 경로 탐색, Office 매크로, PDF 동작, Keras `Lambda` 레이어, ONNX 외부 데이터, 여러 읽기 블록에 걸쳐 나뉜 비밀 값(항상 출력하지 않음). Hypothesis가 모든 파일 이름에 무작위 바이트를 넣어 어떤 것도 충돌(crash)하지 않음을 증명합니다.
- **신뢰할 수 없는 텍스트:** 위조된 서명자 이름, 매니페스트 이름으로 심어 둔 파일, 아카이브 항목 이름 속의 터미널 이스케이프 시퀀스, 대시로 시작하는 이름의 디렉터리.
- **속성 기반 테스트(Hypothesis):** 어떤 파일 내용이든 비트 하나만 뒤집어도 탐지됩니다.
- **내부 pytest 세션(`pytester`)을 통한 pytest 플러그인:** 변조된 릴리스는 모든 테스트를 차단하고, 신뢰할 수 없는 서명자는 거부되며, 실행 도중 데이터셋을 수정하는 테스트는 세션을 실패시키고, 거부된 실행과 완료된 실행 모두 원장에 기록됩니다.
- **원장 공격:** 수정, 재서명, 삭제, 순서 변경, 삽입된 항목, 잘못된 키, `--expect-head` 사용 여부에 따른 끝부분 잘라내기.
- **청크 위치 찾기:** 인접하거나 멀리 떨어진 변경 청크, 잘라내기, 손상된 safetensors 헤더, 수정된 텐서 이름 지목, 그리고 Hypothesis 속성: 어떤 파일 크기와 어떤 뒤집힌 바이트에 대해서도 보고된 청크와 바이트 범위가 해당 바이트를 포함합니다.
- **HMAC 모드:** 매니페스트 어디에도 민감한 내용의 일반 해시가 없음, 키 누락과 잘못된 키, 무차별 대입 시연.
- **텐서 위치 찾기:** 바이트가 바뀌면 모델의 모든 텐서가 이름으로 지목됨, 두 텐서 동시 변경, 수정된 헤더, 이름이 바뀌거나 삽입된 텐서, 더 이상 safetensors가 아닌 파일, 그리고 Hypothesis 속성: 어떤 텐서 배치와 어떤 뒤집힌 바이트에 대해서도 그 바이트를 담은 텐서만 정확히 보고됩니다.
- **키 없는 서명:** 가짜 Sigstore(동일한 신원 규칙을 강제하는 로컬 CA)로 전체 흐름을 다룹니다. 잘못된 신원, 잘못된 발급자, 위조된 신원 클레임, 수정된 매니페스트, 키 기반 신뢰에 대한 키 없는 매니페스트와 그 반대, 키 없는 원장, CLI와 플러그인 옵션이 포함됩니다. 실제 Sigstore 왕복은 워크플로 자체의 신원으로 CI에서 실행됩니다.
- **저장소 파일:** CI 워크플로와 액션은 YAML로 파싱되어야 하고, 키 없는 작업은 OIDC 토큰을 받을 수 있어야 하며, 어떤 액션 입력도 셸 스크립트 안에서 확장되어서는 안 됩니다.
- **watch 모드:** 수정, 크기가 같은 수정, 추가, 삭제, 건드렸지만 바뀌지 않은 파일, 변경 후 복원된 파일, 실행 도중 데이터셋을 수정하는 실제 자식 프로세스, `--kill-on-change`, 종료 코드 전달, 봉인이 깨져서 시작조차 되지 않는 명령.

## modeloath 릴리스 검증

modeloath은 자신의 릴리스도 봉인합니다. [릴리스 워크플로](.github/workflows/release.yml)가 wheel과 sdist를 빌드하고, 자체 GitHub 신원으로 키 없이 봉인한 뒤 검증하고, `modeloath-release.manifest.json`을 GitHub 릴리스에 첨부합니다. `dist/`에 내려받은 파일을 확인하려면 다음을 실행하세요.

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.4.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## 로드맵

- [x] 검증 실패 시 실행을 차단하는 `pytest` 플러그인과 GitHub Action
- [x] 매니페스트, 테스트 결과, 머신, 시각을 연결하고 실행 간에 해시로 이어지는 서명된 실행 보고서
- [x] 테스트 실행 후 재검증 (실행 중 변경이 있으면 세션 실패)
- [x] `watch` 모드: 긴 학습 또는 평가 실행 중 발생하는 변경을 탐지
- [x] 큰 파일에서 어느 바이트가 바뀌었는지 찾아내는 청크별 해시
- [x] 어떤 safetensors 텐서가 바뀌었는지 정확히 지목하는 텐서별 해시
- [x] 일반 해시가 무차별 대입될 수 있는, 작고 엔트로피가 낮은 민감 파일을 위한 HMAC 모드
- [x] Sigstore 키 없는 서명 (OIDC 신원, 단기 인증서, 공개 투명성 로그)
- [ ] 원장 헤드를 투명성 로그에 고정하여 `--expect-head` 없이도 제거된 끝부분을 탐지
- [ ] 최신성 정책: 일정 기간보다 오래된 매니페스트, 또는 확인된 최신 매니페스트보다 오래된 매니페스트를 거부

## 기여하기

이슈와 풀 리퀘스트를 환영합니다. [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요. 변조된 파일이 `verify`를 통과하는 방법을 찾으셨나요? [SECURITY.md](SECURITY.md)에 설명된 대로 비공개로 제보해 주세요. 변경 사항은 [CHANGELOG.md](CHANGELOG.md)에서 확인할 수 있습니다.

## 라이선스

[MIT](LICENSE)
