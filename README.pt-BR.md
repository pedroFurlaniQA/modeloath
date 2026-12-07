<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-dark.svg">
    <img alt="modeloath: Every model takes an oath. Verify every byte." src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-light.svg" width="760">
  </picture>
</p>

<!-- languages:start -->
<p align="center">
  <a href="README.md">English</a> |
  <b>Português</b> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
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
  <a href="#instalação">Instalação</a> ·
  <a href="#início-rápido">Início rápido</a> ·
  <a href="#assinatura-sem-chave-sigstore">Assinatura sem chave</a> ·
  <a href="#bloqueie-suas-execuções-de-teste-plugin-do-pytest">Plugin do pytest</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">Modelo de ameaças</a>
</p>

<p align="center">
  <img alt="Gravação de terminal: o modeloath sinaliza um checkpoint malicioso, sela uma release, aponta o único tensor que foi editado, bloqueia a execução do pytest e a suíte do próprio projeto passa" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>Gravado ao vivo, sem montagem: <a href="scripts/record_demo.py">scripts/record_demo.py</a> executa cada comando e renderiza o que ele imprimiu.
  Um único byte alterado em um modelo de 147 tensores, e o modeloath aponta a camada exata · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

> Esta é uma tradução do [README em inglês](README.md). Se houver diferenças entre as versões, a versão em inglês prevalece.

---

> **oath** /oʊθ/ *(inglês: juramento)*: uma promessa solene e vinculante. Todo modelo selado pelo modeloath carrega uma: uma declaração assinada de exatamente quais bytes foram aprovados, que qualquer pessoa pode conferir.

**Comprove que o modelo e o dataset em uma máquina são exatamente os que foram aprovados, e que nada neles executa código ao ser carregado.**

O `modeloath` sela um diretório de artefatos de IA (pesos, checkpoints, datasets) em um manifesto assinado e o verifica em qualquer lugar: em uma máquina de testes, no CI ou antes de uma execução de treinamento ou avaliação. Ele responde a três perguntas:

| Pergunta | Como |
|---|---|
| **Integridade**: algum byte mudou? | SHA-256 em streaming por arquivo + uma raiz de Merkle (RFC 6962) sobre o conjunto inteiro |
| **Autenticidade**: quem aprovou estes arquivos? | Assinatura Ed25519 sobre o manifesto canônico, ou assinatura sem chave com Sigstore vinculada a uma identidade (uma pessoa ou um workflow de CI) |
| **Segurança**: carregar este arquivo pode executar código? | Análise estática de opcodes de pickle + verificações de formato de safetensors / GGUF / NumPy, sem nunca fazer unpickle |

### Por quê

- **Avaliações reproduzíveis.** A nota de uma avaliação só tem valor se você consegue provar qual dataset e quais pesos a produziram. Um `eval.jsonl` editado em silêncio ou um checkpoint trocado invalida o resultado.
- **Cadeia de suprimentos de modelos.** Checkpoints baseados em pickle (`.pt`, `.pkl`, `.ckpt`, `.bin`) podem executar código arbitrário no `torch.load`. Modelos baixados precisam ser verificados antes de qualquer pessoa carregá-los.
- **Dados sensíveis em máquinas de teste.** As equipes precisam de evidências de que os dados usados em um teste eram os dados aprovados, sem que os dados em si saiam da máquina. Apenas digests são gravados no manifesto, e arquivos pequenos e sensíveis recebem um HMAC com chave, para que nem o digest revele nada.

### Provas, não promessas

| Afirmação | Evidência |
|---|---|
| Funciona em Linux, macOS e Windows | O [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml) roda a suíte nos três, com Python 3.10 e 3.12, a cada push |
| Detecta o que diz detectar | Mais de 200 testes: vetores SHA-256 do NIST, bit flips baseados em propriedades, pickles maliciosos, assinaturas forjadas, reescritas do ledger ([detalhes](#testes)) |
| A GitHub Action realmente falha diante de adulteração | O CI envenena uma resposta no [conjunto de avaliação de demonstração](examples/demo-release) e exige que a action falhe |
| A assinatura sem chave funciona contra o Sigstore real | Um job de CI sela com a própria identidade OIDC a cada push e depois exige que uma identidade errada e um arquivo adulterado sejam rejeitados |
| O modeloath confia no próprio selo | Toda release é selada pelo modeloath no CI; [verifique você mesmo](#verificar-uma-release-do-modeloath) |
| A demonstração acima é real | [scripts/record_demo.py](scripts/record_demo.py) a grava a partir de comandos reais; execute e compare |

## Instalação

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Python 3.10+ em Linux, macOS e Windows. A única dependência obrigatória é o `cryptography`.

## Início rápido

```bash
# 1. Crie um par de chaves de assinatura (proteja-o com senha definindo MODELOATH_KEY_PASSPHRASE)
modeloath keygen --out-dir keys

# 2. Aprovador: calcule o hash, escaneie e assine uma release de modelo
modeloath seal ./release --key keys/modeloath.key

# 3. Máquina de testes / CI: verifique antes de usar os arquivos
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

Escaneie um modelo baixado sem assinar nada:

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## Encontre onde um modelo mudou

Todo arquivo safetensors também recebe um hash **tensor por tensor** (incluindo o cabeçalho), na mesma leitura do hash do arquivo inteiro. Quando um deles muda, o `verify` aponta exatamente quais tensores diferem:

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

Isso transforma "o checkpoint está corrompido" em "os pesos da MLP da camada 17 foram alterados": uma cópia ruim, um bit flip no disco ou alguém editando uma camada de propósito. Tensores renomeados ou injetados aparecem como `(removed)` / `(new)`, e um cabeçalho editado aparece como `<header>`.

Os demais arquivos maiores que 4 MiB (use `--chunk-mib` para alterar; `0` desativa os dois recursos) recebem um hash por chunk, de modo que o `verify` consegue ao menos dizer quais intervalos de bytes mudaram:

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## Arquivos sensíveis (HMAC)

Um SHA-256 simples de um arquivo pequeno e previsível, como o ID de um único cliente, pode ser revertido calculando o hash de todos os candidatos. Marque esses arquivos como sensíveis e eles passam a receber um **HMAC-SHA256 com uma chave secreta**:

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

O manifesto armazena apenas o HMAC e uma impressão digital pública da chave (`hmac_key_id`), então um verificador com a chave errada é avisado disso, em vez de ver todos os arquivos como modificados. Arquivos sensíveis nunca recebem hash por chunk, já que hashes simples por chunk vazariam justamente o que o HMAC protege. [Um teste](tests/test_hmac.py) mostra o ataque: a enumeração recupera um CPF a partir do SHA-256, mas não a partir do HMAC.

## Assinatura sem chave (Sigstore)

Uma chave privada de longa duração é o ponto mais fraco de qualquer esquema de assinatura: ela pode vazar, precisa ser rotacionada e todo verificador precisa de uma cópia da metade pública. Com `--sigstore`, não existe chave nenhuma:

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

Como funciona: a autoridade certificadora do Sigstore (Fulcio) emite um certificado válido por cerca de dez minutos que vincula um par de chaves novo à identidade OIDC; o manifesto é assinado com ele, e a assinatura é registrada no log de transparência público do Sigstore (Rekor). O envelope do manifesto carrega o bundle inteiro. O `verify` confere a cadeia de certificados, a prova de inclusão no log e a assinatura, e então exige que a identidade e o emissor do certificado sejam exatamente os informados.

Assim, "quem aprovou este modelo?" passa a ser "o workflow de release na `main` de `acme/models`", o que é auditável, em vez de "quem tinha a `approver.key`". O ledger (`modeloath ledger verify`) aceita as mesmas opções `--cert-identity`, assim como o `watch` e o plugin do pytest (`--modeloath-cert-identity`, `--modeloath-cert-oidc-issuer`).

> **Privacidade:** a identidade do signatário (um endereço de e-mail, no caso de uma pessoa) é gravada em um log **público**. Assine a partir de um workflow de CI ou de uma conta de equipe se isso for importante.

## Monitore execuções longas

O `verify` confere um único instante. Um treinamento dura horas, e um dataset trocado no meio e depois recolocado passaria em uma checagem feita antes e depois. O `watch` verifica e depois continua monitorando enquanto um comando roda:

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

Um arquivo que desviou ao menos uma vez mantém a execução como falha, mesmo depois de restaurado. O `--kill-on-change` interrompe o job no primeiro desvio; sem ele, o job termina e o modeloath retorna `1`. Fora isso, o modeloath retorna o próprio código de saída do comando. Com `--ledger`, cada evento vai para um relatório de execução assinado.

Ele consulta tamanho e data de modificação e recalcula o hash apenas do que foi tocado: sem dependências extras, e funciona em sistemas de arquivos de rede, onde as notificações de mudança não são confiáveis. Os limites estão no [modelo de ameaças](docs/THREAT_MODEL.md).

### Códigos de saída (para gates de CI)

| Código | Significado |
|---|---|
| `0` | Assinatura válida e todos os arquivos conferem |
| `1` | Arquivos modificados, adicionados ou removidos (`scan`: conteúdo perigoso encontrado) |
| `2` | Assinatura inválida, ou assinada por uma chave não confiável |
| `3` | Erro de uso (chave ausente, manifesto malformado, selagem recusada) |

`--json` gera um relatório legível por máquina; `--summary-file PATH` também acrescenta um resumo em markdown (por exemplo, a `$GITHUB_STEP_SUMMARY`).

## Bloqueie suas execuções de teste (plugin do pytest)

Instalar o modeloath registra um plugin do pytest. Ele não faz nada até você apontá-lo para um diretório selado:

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **Antes de qualquer teste rodar**, cada diretório de `--modeloath-verify` é verificado. Se algum falhar, o pytest para e nenhum teste é executado.
2. **Depois da execução**, os diretórios são verificados de novo. Um arquivo que mudou *enquanto os testes rodavam* faz a sessão falhar, mesmo que todos os testes tenham passado.
3. **Com `--modeloath-ledger`**, um relatório de execução assinado é acrescentado a um ledger de evidências, inclusive nas execuções recusadas.

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

As mesmas configurações funcionam a partir do `pytest.ini` (`modeloath_verify`, `modeloath_pubkey`, `modeloath_ledger`, `modeloath_run_key`). Uma fixture `modeloath_manifests` entrega aos testes os manifestos verificados, de modo que os resultados possam citar exatamente em quais artefatos foram executados.

## Livro-razão de evidências

Cada relatório de execução registra os artefatos (hash do manifesto, raiz de Merkle, signatário), se eles foram verificados antes e depois da execução, as contagens de testes, a máquina e o horário. Ele é assinado com a **chave do runner** (separada da do aprovador) e armazena o hash da entrada anterior, de modo que o ledger é uma cadeia de hashes:

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

Editar, apagar ou reordenar qualquer entrada passada quebra a cadeia a partir daquele ponto. Reassinar uma entrada editada não adianta: a *próxima* entrada continua apontando para a original. Reescrever também todas as entradas seguintes, ou remover as mais recentes, só é detectável comparando com um hash de head guardado fora do alcance do runner (`--expect-head`).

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

O job falha a menos que o diretório corresponda ao seu manifesto assinado, e o resultado aparece no resumo do job. As entradas chegam ao shell por variáveis de ambiente, nunca por expansão `${{ }}` dentro do script, de modo que um nome de diretório malicioso não consegue injetar comandos.

Este repositório usa a própria ferramenta (dogfooding): o [CI](.github/workflows/ci.yml) verifica a [release de demonstração](examples/demo-release) selada, **envenena uma resposta no conjunto de avaliação e exige que a action falhe**, e executa [uma avaliação de exemplo](examples/test_demo_eval.py) atrás do gate do pytest. A cada push, um job **sem chave** sela a demonstração com a identidade OIDC do próprio workflow, verifica pela CLI e pela action, e exige que uma identidade diferente e um arquivo adulterado sejam rejeitados. A demonstração foi selada por [uma chave descartável](examples/make_demo.py) cuja metade privada foi destruída, então ninguém consegue reassiná-la.

## Como funciona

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

Decisões de design que merecem destaque:

- **Árvore de Merkle com separação de domínio.** Folhas e nós internos usam prefixos diferentes (como no Certificate Transparency), então uma folha nunca pode se passar por um nó interno. Cada folha vincula o *caminho* do arquivo ao seu hash, de modo que a troca do conteúdo de dois arquivos é detectada.
- **As exclusões são assinadas.** Os padrões de `--exclude` ficam armazenados dentro do manifesto assinado. O verificador nunca aceita exclusões pela linha de comando, então ninguém consegue esconder um arquivo plantado na hora da verificação.
- **Sem symlinks, sem traversal.** Symlinks e junctions são recusados, e os caminhos do manifesto são validados mesmo quando a assinatura é válida.
- **O scanner de pickle nunca faz unpickle.** Ele percorre os opcodes com `pickletools`, resolvendo `GLOBAL`, `STACK_GLOBAL` e strings memoizadas, e lida com checkpoints zip do PyTorch e com pickles legados concatenados. Callables conhecidos de ML (`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict`, ...) são permitidos; `os`, `subprocess`, `builtins.eval` etc. são marcados como perigosos; qualquer outra coisa gera um aviso.
- **Segredos ficam fora do argv.** A senha da chave vem de `MODELOATH_KEY_PASSPHRASE`, nunca de uma flag que acabaria no histórico do shell.

Veja [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) para saber contra o que o `modeloath` protege e contra o que não protege.

## Testes

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

A suíte (mais de 200 testes) cobre:

- **Vetores SHA-256 do NIST FIPS 180-2**, incluindo a mensagem de um milhão de `a`, processada em streaming com tamanhos de chunk que cruzam fronteiras de bloco.
- **Cenários de adulteração:** arquivos modificados, modificados com o mesmo tamanho, adicionados, removidos e renomeados; um atacante que edita tanto um arquivo quanto o hash dele no manifesto; chaves não confiáveis; um key id forjado; exclusões ampliadas; path traversal dentro de um manifesto validamente assinado.
- **Checkpoints maliciosos:** payloads com `os.system` nos protocolos de pickle 0, 2, 4 e 5, dentro de arquivos zip do PyTorch e em pickles legados concatenados; cabeçalhos safetensors malformados e sobrepostos.
- **Testes baseados em propriedades (Hypothesis):** para qualquer conteúdo de arquivo, inverter qualquer bit isolado é detectado.
- **O plugin do pytest, por meio de sessões internas do pytest (`pytester`):** releases adulteradas bloqueiam todos os testes, signatários não confiáveis são recusados, um teste que edita um dataset no meio da execução faz a sessão falhar, e execuções recusadas e concluídas vão parar no ledger.
- **Ataques ao ledger:** entradas editadas, reassinadas, apagadas, reordenadas e injetadas, uma chave errada, e uma cauda truncada com e sem `--expect-head`.
- **Localização de chunks:** chunks alterados adjacentes e distantes, truncamento, um cabeçalho safetensors corrompido, o tensor editado apontado pelo nome, e uma propriedade do Hypothesis: para qualquer tamanho de arquivo e qualquer byte invertido, o chunk e o intervalo de bytes reportados contêm esse byte.
- **Modo HMAC:** nenhum hash simples de conteúdo sensível em qualquer parte do manifesto, chaves ausentes e erradas, e uma demonstração de força bruta.
- **Localização de tensores:** todo tensor de um modelo é apontado pelo nome quando seus bytes mudam, dois tensores ao mesmo tempo, um cabeçalho editado, tensores renomeados e injetados, um arquivo que deixou de ser safetensors, e uma propriedade do Hypothesis: para qualquer layout de tensores e qualquer byte invertido, exatamente o tensor que contém esse byte é reportado.
- **Assinatura sem chave:** um Sigstore falso (uma CA local que aplica as mesmas regras de identidade) cobre todo o encanamento: identidade errada, emissor errado, claim de identidade forjada, manifesto editado, manifestos sem chave contra confiança baseada em chave e vice-versa, um ledger sem chave, e as opções da CLI e do plugin. O ciclo completo com o Sigstore real roda no CI com a identidade do próprio workflow.
- **Arquivos do repositório:** o workflow de CI e a action precisam ser YAML válido, o job sem chave precisa conseguir obter um token OIDC, e nenhuma entrada da action pode ser expandida dentro de um script de shell.
- **Modo watch:** arquivos modificados, modificados com o mesmo tamanho, adicionados, removidos, tocados mas inalterados, e alterados e depois restaurados; um processo filho real que edita um dataset no meio da execução, `--kill-on-change`, propagação do código de saída, e um comando que nunca inicia porque o selo está quebrado.

## Verificar uma release do modeloath

O modeloath sela as próprias releases. O [workflow de release](.github/workflows/release.yml) gera o wheel e o sdist, sela os dois sem chave com a própria identidade do GitHub, verifica e anexa `modeloath-release.manifest.json` à release do GitHub. Para conferir os arquivos que você baixou para `dist/`:

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.3.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## Roadmap

- [x] Plugin do `pytest` e GitHub Action que bloqueiam uma execução quando a verificação falha
- [x] Relatório de execução assinado ligando manifesto, resultados dos testes, máquina e horário, encadeado por hash entre execuções
- [x] Reverificação após uma execução de testes (mudanças durante a execução fazem a sessão falhar)
- [x] Modo `watch`: detecta mudanças enquanto treinamentos ou avaliações longos estão em andamento
- [x] Hashes por chunk que localizam quais bytes de um arquivo grande mudaram
- [x] Hashes por tensor que apontam exatamente quais tensores safetensors mudaram
- [x] Modo HMAC para arquivos sensíveis pequenos e de baixa entropia, cujos hashes simples poderiam ser quebrados por força bruta
- [x] Assinatura sem chave com Sigstore (identidade OIDC, certificado de curta duração, log de transparência público)
- [ ] Ancorar o head do ledger em um log de transparência, para que uma cauda removida seja detectável sem `--expect-head`
- [ ] Política de atualidade: rejeitar manifestos mais antigos que uma determinada idade, ou mais antigos que o mais recente já visto

## Contribuindo

Issues e pull requests são bem-vindos; veja [CONTRIBUTING.md](CONTRIBUTING.md). Encontrou uma forma de passar arquivos adulterados pelo `verify`? Por favor, relate de forma privada, conforme descrito em [SECURITY.md](SECURITY.md). As mudanças estão listadas em [CHANGELOG.md](CHANGELOG.md).

## Licença

[MIT](LICENSE)
