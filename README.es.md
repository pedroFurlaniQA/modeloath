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
  <b>Español</b> |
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
  <a href="#instalación">Instalación</a> ·
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="#firma-sin-claves-sigstore">Firma sin claves</a> ·
  <a href="#protege-tus-ejecuciones-de-pruebas-plugin-de-pytest">Plugin de pytest</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">Modelo de amenazas</a>
</p>

<p align="center">
  <img alt="Grabación de terminal: modeloath detecta un checkpoint malicioso, sella una versión, señala el único tensor que fue editado, bloquea la ejecución de pytest y la suite propia del proyecto pasa" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>Grabado en vivo, sin maquetas: <a href="scripts/record_demo.py">scripts/record_demo.py</a> ejecuta cada comando y muestra lo que imprimió.
  Un solo byte alterado en un modelo de 147 tensores, y modeloath señala la capa exacta · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

> Esta es una traducción del [README en inglés](README.md). Si hay alguna diferencia entre ambas versiones, prevalece la versión en inglés.

---

> **oath** /oʊθ/ *(inglés: juramento)*: una promesa solemne y vinculante. Cada modelo sellado por modeloath lleva una: una declaración firmada de exactamente qué bytes se aprobaron, que cualquiera puede comprobar.

**Demuestra que el modelo y el dataset de una máquina son exactamente los que fueron aprobados, y que nada en ellos ejecuta código al cargarse.**

`modeloath` sella un directorio de artefactos de IA (pesos, checkpoints, datasets) en un manifiesto firmado y luego lo verifica en cualquier lugar: en una máquina de pruebas, en CI o antes de una ejecución de entrenamiento o evaluación. Responde tres preguntas:

| Pregunta | Cómo |
|---|---|
| **Integridad**: ¿cambió algún byte? | SHA-256 en streaming por archivo + una raíz de Merkle RFC 6962 sobre todo el conjunto |
| **Autenticidad**: ¿quién aprobó estos archivos? | Firma Ed25519 sobre el manifiesto canónico, o firma sin claves con Sigstore vinculada a una identidad (una persona o un workflow de CI) |
| **Seguridad**: ¿cargar este archivo puede ejecutar código? | Análisis estático de opcodes de pickle + verificación de formato de safetensors / GGUF / NumPy, sin deserializar nunca con pickle |

### Por qué

- **Evaluaciones reproducibles.** Una puntuación de evaluación solo tiene sentido si puedes demostrar qué dataset y qué pesos la produjeron. Un `eval.jsonl` editado en silencio o un checkpoint reemplazado invalidan el resultado.
- **Cadena de suministro de modelos.** Los checkpoints basados en pickle (`.pt`, `.pkl`, `.ckpt`, `.bin`) pueden ejecutar código arbitrario en `torch.load`. Los modelos descargados deben revisarse antes de que alguien los cargue.
- **Datos sensibles en máquinas de pruebas.** Los equipos necesitan evidencia de que los datos usados en una prueba eran los aprobados, sin que los datos salgan de la máquina. En el manifiesto solo se escriben digests, y los archivos pequeños y sensibles reciben un HMAC con clave para que ni siquiera su digest revele algo.

### Pruebas, no promesas

| Afirmación | Evidencia |
|---|---|
| Funciona en Linux, macOS y Windows | [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml) ejecuta la suite en los tres, con Python 3.10 y 3.12, en cada push |
| Detecta lo que dice detectar | Más de 200 pruebas: vectores SHA-256 del NIST, inversiones de bits basadas en propiedades, pickles maliciosos, firmas falsificadas, reescrituras del ledger ([detalles](#pruebas)) |
| La GitHub Action realmente falla ante una manipulación | CI envenena una respuesta en el [conjunto de evaluación de la demo](examples/demo-release) y exige que la action falle |
| La firma sin claves funciona contra el Sigstore real | Un job de CI sella con su propia identidad OIDC en cada push y luego exige que una identidad incorrecta y un archivo manipulado sean rechazados |
| modeloath confía en su propio sello | Cada versión es sellada por modeloath en CI; [verifícalo tú mismo](#verifica-una-versión-de-modeloath) |
| La demo de arriba es real | [scripts/record_demo.py](scripts/record_demo.py) la graba a partir de comandos en vivo; ejecútalo y compara |

## Instalación

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Python 3.10+ en Linux, macOS y Windows. La única dependencia obligatoria es `cryptography`.

## Inicio rápido

```bash
# 1. Crea un par de claves de firma (cífralo definiendo MODELOATH_KEY_PASSPHRASE)
modeloath keygen --out-dir keys

# 2. Aprobador: calcula hashes, escanea y firma una versión del modelo
modeloath seal ./release --key keys/modeloath.key

# 3. Máquina de pruebas / CI: verifica antes de usar los archivos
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

Escanea un modelo descargado sin firmar nada:

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## Encuentra dónde cambió un modelo

Cada archivo safetensors también se hashea **tensor por tensor** (incluido el encabezado), en la misma lectura que el hash del archivo completo. Cuando uno cambia, `verify` nombra exactamente los tensores que difieren:

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

Eso convierte "el checkpoint está corrupto" en "los pesos del MLP de la capa 17 fueron alterados": una copia defectuosa, un bit invertido en el disco o alguien que editó una capa a propósito. Los tensores renombrados o inyectados aparecen como `(removed)` / `(new)`, y un encabezado editado como `<header>`.

Los demás archivos de más de 4 MiB (`--chunk-mib` para cambiarlo, `0` para desactivar ambos) reciben un hash por fragmento, de modo que `verify` al menos pueda indicar qué rangos de bytes cambiaron:

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## Archivos sensibles (HMAC)

Un SHA-256 simple de un archivo pequeño y predecible, como el identificador de un cliente, puede revertirse hasheando cada candidato posible. Marca esos archivos como sensibles y recibirán un **HMAC-SHA256 con una clave secreta** en su lugar:

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

El manifiesto almacena solo el HMAC y una huella pública de la clave (`hmac_key_id`), de modo que a un verificador con la clave equivocada se le avisa en lugar de ver todos los archivos como modificados. Los archivos sensibles nunca se hashean por fragmentos, ya que los hashes simples por fragmento filtrarían lo que el HMAC protege. [Una prueba](tests/test_hmac.py) muestra el ataque: la enumeración recupera un CPF a partir de su SHA-256, pero no a partir de su HMAC.

## Firma sin claves (Sigstore)

Una clave privada de larga duración es la parte más débil de cualquier esquema de firma: puede filtrarse, hay que rotarla y cada verificador necesita una copia de la mitad pública. Con `--sigstore` no hay ninguna clave:

```bash
pip install "modeloath[sigstore]"

# En GitHub Actions (permissions: id-token: write) se usa la identidad propia del workflow.
# En una laptop, un inicio de sesión en el navegador (Google, GitHub o Microsoft) demuestra quién eres.
modeloath seal ./release --sigstore

# Confía en una identidad en lugar de un archivo de clave
modeloath verify ./release \
  --cert-identity https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

Cómo funciona: la autoridad certificadora de Sigstore (Fulcio) emite un certificado válido por unos diez minutos que vincula un par de claves nuevo a la identidad OIDC; el manifiesto se firma con él y la firma queda registrada en el log de transparencia público de Sigstore (Rekor). El sobre del manifiesto lleva todo el bundle. `verify` comprueba la cadena de certificados, la prueba de inclusión en el log y la firma, y luego exige que la identidad y el emisor del certificado sean exactamente los indicados.

Así, "¿quién aprobó este modelo?" pasa a ser "el workflow de release en `main` de `acme/models`", algo auditable, en lugar de "quien tuviera `approver.key`". El ledger (`modeloath ledger verify`) acepta las mismas opciones `--cert-identity`, igual que `watch` y el plugin de pytest (`--modeloath-cert-identity`, `--modeloath-cert-oidc-issuer`).

> **Privacidad:** la identidad del firmante (una dirección de correo, en el caso de una persona) se escribe en un log **público**. Firma desde un workflow de CI o una cuenta de equipo si esto te importa.

## Vigila las ejecuciones largas

`verify` revisa un instante. Un entrenamiento dura horas, y un dataset reemplazado a mitad de camino y devuelto a su lugar pasaría una revisión previa y posterior. `watch` verifica y luego sigue vigilando mientras se ejecuta un comando:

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

Un archivo que se desvió aunque sea una vez mantiene la ejecución como fallida, incluso después de restaurarse. `--kill-on-change` detiene el trabajo en la primera desviación; sin esa opción, el trabajo termina y modeloath devuelve `1`. De lo contrario, modeloath devuelve el código de salida del propio comando. Con `--ledger`, cada evento se registra en un informe de ejecución firmado.

Consulta el tamaño y la fecha de modificación periódicamente y vuelve a calcular el hash solo de lo que se tocó: sin dependencias adicionales, y funciona en sistemas de archivos de red donde las notificaciones de cambios no son fiables. Los límites están en el [modelo de amenazas](docs/THREAT_MODEL.md).

### Códigos de salida (para compuertas de CI)

| Código | Significado |
|---|---|
| `0` | Firma válida y todos los archivos coinciden |
| `1` | Archivos modificados, añadidos o eliminados (`scan`: se encontró contenido peligroso) |
| `2` | Firma inválida o firmada por una clave no confiable |
| `3` | Error de uso (falta una clave, manifiesto mal formado, sellado rechazado) |

`--json` produce un informe legible por máquinas; `--summary-file PATH` además agrega un resumen en markdown (por ejemplo, a `$GITHUB_STEP_SUMMARY`).

## Protege tus ejecuciones de pruebas (plugin de pytest)

Al instalar modeloath se registra un plugin de pytest. No hace nada hasta que lo apuntas a un directorio sellado:

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **Antes de que corra cualquier prueba**, se revisa cada directorio indicado en `--modeloath-verify`. Si alguno falla, pytest se detiene y no se ejecuta ninguna prueba.
2. **Después de la ejecución**, los directorios se verifican de nuevo. Un archivo que cambió *mientras corrían las pruebas* hace fallar la sesión, aunque todas las pruebas hayan pasado.
3. **Con `--modeloath-ledger`**, se agrega un informe de ejecución firmado a un ledger de evidencia, también para las ejecuciones rechazadas.

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

La misma configuración funciona desde `pytest.ini` (`modeloath_verify`, `modeloath_pubkey`, `modeloath_ledger`, `modeloath_run_key`). Un fixture `modeloath_manifests` entrega a las pruebas los manifiestos verificados, de modo que los resultados puedan citar exactamente en qué artefactos se ejecutaron.

## Libro de evidencia

Cada informe de ejecución registra los artefactos (hash del manifiesto, raíz de Merkle, firmante), si se verificaron antes y después de la ejecución, los conteos de pruebas, la máquina y la hora. Se firma con la **clave del ejecutor** (distinta de la del aprobador) y guarda el hash de la entrada anterior, por lo que el ledger es una cadena de hashes:

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

Editar, eliminar o reordenar cualquier entrada pasada rompe la cadena desde ese punto en adelante. Volver a firmar una entrada editada no sirve: la *siguiente* entrada sigue apuntando a la original. Reescribir también todas las entradas posteriores, o eliminar las más recientes, solo se puede detectar contra un hash de cabecera guardado fuera del alcance del ejecutor (`--expect-head`).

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

El job falla a menos que el directorio coincida con su manifiesto firmado, y el resultado aparece en el resumen del job. Las entradas llegan al shell mediante variables de entorno, nunca mediante la expansión `${{ }}` dentro del script, de modo que un nombre de directorio manipulado no pueda inyectar comandos.

Este repositorio la usa en su propio desarrollo: [CI](.github/workflows/ci.yml) verifica la [versión de demo](examples/demo-release) sellada, **envenena una respuesta de su conjunto de evaluación y exige que la action falle**, y ejecuta [una evaluación de ejemplo](examples/test_demo_eval.py) detrás de la compuerta de pytest. En cada push, un job **sin claves** sella la demo con la identidad OIDC propia del workflow, la verifica mediante la CLI y la action, y exige que una identidad distinta y un archivo manipulado sean rechazados. La demo fue sellada con [una clave desechable](examples/make_demo.py) cuya mitad privada se descartó, así que nadie puede volver a firmarla.

## Cómo funciona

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

Decisiones de diseño que vale la pena destacar:

- **Árbol de Merkle con separación de dominios.** Las hojas y los nodos internos usan prefijos distintos (como en Certificate Transparency), de modo que una hoja nunca pueda hacerse pasar por un nodo interno. Cada hoja vincula la *ruta* del archivo con su hash, por lo que el intercambio del contenido de dos archivos se detecta.
- **Las exclusiones van firmadas.** Los patrones de `--exclude` se almacenan dentro del manifiesto firmado. El verificador nunca acepta exclusiones desde la línea de comandos, así que nadie puede ocultar un archivo plantado al momento de verificar.
- **Sin symlinks ni traversal.** Se rechazan los symlinks y las junctions, y las rutas del manifiesto se validan incluso cuando la firma es válida.
- **El escáner de pickle nunca deserializa.** Recorre los opcodes con `pickletools`, resolviendo `GLOBAL`, `STACK_GLOBAL` y las cadenas memorizadas, y maneja los checkpoints zip de PyTorch y los pickles heredados concatenados. Los callables conocidos de ML (`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict`, ...) se permiten; `os`, `subprocess`, `builtins.eval`, etc. se marcan como peligrosos; cualquier otro genera una advertencia.
- **Los secretos no pasan por argv.** La frase de contraseña de la clave se toma de `MODELOATH_KEY_PASSPHRASE`, nunca de una opción que quedaría en el historial del shell.

Consulta [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) para saber contra qué protege `modeloath` y contra qué no.

## Pruebas

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

La suite (más de 200 pruebas) cubre:

- **Vectores SHA-256 NIST FIPS 180-2**, incluido el mensaje de un millón de `a`, procesado en streaming con tamaños de fragmento que cruzan los límites de bloque.
- **Escenarios de manipulación:** archivos modificados, modificados con el mismo tamaño, añadidos, eliminados y renombrados; un atacante que edita tanto un archivo como el hash en su manifiesto; claves no confiables; un id de clave falsificado; exclusiones ampliadas; path traversal dentro de un manifiesto con firma válida.
- **Checkpoints maliciosos:** payloads de `os.system` en los protocolos pickle 0, 2, 4 y 5, dentro de archivos zip de PyTorch y en pickles heredados concatenados; encabezados safetensors mal formados y superpuestos.
- **Pruebas basadas en propiedades (Hypothesis):** para cualquier contenido de archivo, se detecta la inversión de cualquier bit individual.
- **El plugin de pytest, mediante sesiones internas de pytest (`pytester`):** las versiones manipuladas bloquean todas las pruebas, los firmantes no confiables son rechazados, una prueba que edita un dataset a mitad de la ejecución hace fallar la sesión, y tanto las ejecuciones rechazadas como las completadas terminan en el ledger.
- **Ataques al ledger:** entradas editadas, vueltas a firmar, eliminadas, reordenadas e inyectadas, una clave incorrecta y una cola truncada con y sin `--expect-head`.
- **Ubicación por fragmentos:** fragmentos modificados adyacentes y distantes, truncamiento, un encabezado safetensors corrupto, el tensor editado señalado por su nombre, y una propiedad de Hypothesis: para cualquier tamaño de archivo y cualquier byte invertido, el fragmento y el rango de bytes reportados contienen ese byte.
- **Modo HMAC:** ningún hash simple de contenido sensible en ninguna parte del manifiesto, claves ausentes e incorrectas, y una demostración de fuerza bruta.
- **Ubicación por tensor:** cada tensor de un modelo se nombra cuando cambian sus bytes, dos tensores a la vez, un encabezado editado, tensores renombrados e inyectados, un archivo que ya no es safetensors, y una propiedad de Hypothesis: para cualquier disposición de tensores y cualquier byte invertido, se reporta exactamente el tensor que contiene ese byte.
- **Firma sin claves:** un Sigstore falso (una CA local que aplica las mismas reglas de identidad) cubre todo el flujo: identidad incorrecta, emisor incorrecto, declaración de identidad falsificada, manifiesto editado, manifiestos sin claves frente a confianza basada en claves y viceversa, un ledger sin claves, y las opciones de la CLI y del plugin. El recorrido completo contra el Sigstore real se ejecuta en CI con la identidad propia del workflow.
- **Archivos del repositorio:** el workflow de CI y la action deben poder interpretarse como YAML, el job sin claves debe poder obtener un token OIDC, y ninguna entrada de la action puede expandirse dentro de un script de shell.
- **Modo watch:** archivos modificados, modificados con el mismo tamaño, añadidos, eliminados, tocados pero sin cambios, y cambiados y luego restaurados; un proceso hijo real que edita un dataset a mitad de la ejecución, `--kill-on-change`, propagación del código de salida, y un comando que nunca arranca porque el sello está roto.

## Verifica una versión de modeloath

modeloath sella sus propias versiones. El [workflow de release](.github/workflows/release.yml) construye el wheel y el sdist, los sella sin claves con su propia identidad de GitHub, los verifica y adjunta `modeloath-release.manifest.json` a la versión de GitHub. Para comprobar los archivos que descargaste en `dist/`:

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.3.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## Hoja de ruta

- [x] Plugin de `pytest` y GitHub Action que bloquean una ejecución cuando falla la verificación
- [x] Informe de ejecución firmado que vincula el manifiesto, los resultados de las pruebas, la máquina y la hora, encadenado por hashes entre ejecuciones
- [x] Reverificación después de una ejecución de pruebas (los cambios durante la ejecución hacen fallar la sesión)
- [x] Modo `watch`: detecta cambios mientras se ejecutan entrenamientos o evaluaciones largas
- [x] Hashes por fragmento que ubican qué bytes de un archivo grande cambiaron
- [x] Hashes por tensor que nombran exactamente qué tensores de safetensors cambiaron
- [x] Modo HMAC para archivos sensibles pequeños y de baja entropía, cuyos hashes simples podrían ser descifrados por fuerza bruta
- [x] Firma sin claves con Sigstore (identidad OIDC, certificado de corta duración, log de transparencia público)
- [ ] Anclar la cabecera del ledger en un log de transparencia, para que una cola eliminada sea detectable sin `--expect-head`
- [ ] Política de vigencia: rechazar manifiestos más antiguos que una edad dada, o más antiguos que el último visto

## Contribuir

Los issues y pull requests son bienvenidos; consulta [CONTRIBUTING.md](CONTRIBUTING.md). ¿Encontraste una forma de pasar archivos manipulados por `verify`? Repórtala en privado, como se describe en [SECURITY.md](SECURITY.md). Los cambios se enumeran en [CHANGELOG.md](CHANGELOG.md).

## Licencia

[MIT](LICENSE)
