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
  <b>Français</b> |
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
  <a href="#installation">Installation</a> ·
  <a href="#démarrage-rapide">Démarrage rapide</a> ·
  <a href="#signature-sans-clé-sigstore">Signature sans clé</a> ·
  <a href="#bloquer-vos-exécutions-de-tests-plugin-pytest">Plugin pytest</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">Modèle de menace</a>
</p>

<p align="center">
  <img alt="Enregistrement du terminal : modeloath signale un checkpoint malveillant, scelle une release, nomme l'unique tenseur modifié, bloque l'exécution de pytest, puis la suite de tests du projet passe" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>Enregistré en direct, pas simulé : <a href="scripts/record_demo.py">scripts/record_demo.py</a> exécute chaque commande et restitue ce qu'elle a affiché.
  Un seul octet inversé dans un modèle de 147 tenseurs, et modeloath désigne la couche exacte · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

> Ceci est une traduction du [README anglais](README.md). En cas de divergence, la version anglaise fait foi.

---

> **oath** /oʊθ/ *(anglais : serment)* : une promesse solennelle et engageante. Chaque modèle scellé par modeloath en porte une : une déclaration signée indiquant exactement quels octets ont été approuvés, que chacun peut vérifier.

**Prouvez que le modèle et le jeu de données présents sur une machine sont exactement ceux qui ont été approuvés, et que rien ne s'exécute au chargement.**

`modeloath` scelle un répertoire d'artefacts d'IA (poids, checkpoints, jeux de données) dans un manifeste signé, puis le vérifie n'importe où : sur une machine de test, en CI ou avant un entraînement ou une évaluation. Il répond à trois questions :

| Question | Comment |
|---|---|
| **Intégrité** : un seul octet a-t-il changé ? | SHA-256 en flux par fichier + une racine de Merkle RFC 6962 sur l'ensemble |
| **Authenticité** : qui a approuvé ces fichiers ? | Signature Ed25519 du manifeste canonique, ou signature sans clé Sigstore liée à une identité (une personne ou un workflow de CI) |
| **Sûreté** : le chargement de ce fichier peut-il exécuter du code ? | Analyse statique des opcodes pickle + contrôles de format safetensors / GGUF / NumPy, sans jamais désérialiser le pickle |

### Pourquoi

- **Évaluations reproductibles.** Un score d'évaluation n'a de sens que si l'on peut prouver quel jeu de données et quels poids l'ont produit. Un `eval.jsonl` modifié en silence ou un checkpoint remplacé invalide le résultat.
- **Chaîne d'approvisionnement des modèles.** Les checkpoints basés sur pickle (`.pt`, `.pkl`, `.ckpt`, `.bin`) peuvent exécuter du code arbitraire lors d'un `torch.load`. Les modèles téléchargés doivent être contrôlés avant que quiconque les charge.
- **Données sensibles sur les machines de test.** Les équipes ont besoin de prouver que les données utilisées dans un test étaient bien les données approuvées, sans que ces données quittent la machine. Seuls des condensats sont écrits dans le manifeste, et les petits fichiers sensibles reçoivent un HMAC à clé : même leur condensat ne révèle rien.

### Des preuves, pas des promesses

| Affirmation | Preuve |
|---|---|
| Fonctionne sous Linux, macOS et Windows | La [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml) exécute la suite sur les trois, avec Python 3.10 et 3.12, à chaque push |
| Détecte ce qu'il prétend détecter | Plus de 200 tests : vecteurs SHA-256 du NIST, inversions de bits par propriétés, pickles malveillants, signatures forgées, réécritures du journal ([détails](#tests)) |
| La GitHub Action échoue réellement en cas d'altération | La CI empoisonne une réponse dans le [jeu d'évaluation de démo](examples/demo-release) et exige que l'action échoue |
| La signature sans clé fonctionne avec le vrai Sigstore | Un job de CI scelle avec sa propre identité OIDC à chaque push, puis exige qu'une mauvaise identité et un fichier altéré soient rejetés |
| modeloath fait confiance à son propre sceau | Chaque release est scellée par modeloath en CI ; [vérifiez-le vous-même](#vérifier-une-release-de-modeloath) |
| La démo ci-dessus est réelle | [scripts/record_demo.py](scripts/record_demo.py) l'enregistre à partir de commandes réelles ; exécutez-le et comparez |

## Installation

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Python 3.10+ sous Linux, macOS et Windows. La seule dépendance obligatoire est `cryptography`.

## Démarrage rapide

```bash
# 1. Créer une paire de clés de signature (la chiffrer en définissant MODELOATH_KEY_PASSPHRASE)
modeloath keygen --out-dir keys

# 2. Approbateur : hacher, analyser et signer une release de modèle
modeloath seal ./release --key keys/modeloath.key

# 3. Machine de test / CI : vérifier avant d'utiliser les fichiers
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

Analyser un modèle téléchargé sans rien signer :

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## Trouver où un modèle a changé

Chaque fichier safetensors est aussi haché **tenseur par tenseur** (en-tête inclus), lors de la même lecture que le hachage du fichier entier. Lorsqu'un tenseur change, `verify` nomme exactement ceux qui diffèrent :

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

On passe ainsi de « le checkpoint est corrompu » à « les poids du MLP de la couche 17 ont été altérés » : une mauvaise copie, un bit inversé sur le disque, ou quelqu'un qui modifie une couche volontairement. Les tenseurs renommés ou injectés apparaissent comme `(removed)` / `(new)`, et un en-tête modifié comme `<header>`.

Les autres fichiers de plus de 4 MiB (`--chunk-mib` pour changer la taille, `0` pour désactiver les deux) reçoivent à la place un condensat par bloc, de sorte que `verify` puisse au moins indiquer quelles plages d'octets ont changé :

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## Fichiers sensibles (HMAC)

Un SHA-256 simple d'un petit fichier prévisible, comme un identifiant client, peut être inversé en hachant tous les candidats. Marquez ces fichiers comme sensibles et ils reçoivent à la place un **HMAC-SHA256 sous une clé secrète** :

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

Le manifeste ne stocke que le HMAC et une empreinte publique de la clé (`hmac_key_id`) : un vérificateur qui utilise la mauvaise clé en est informé, au lieu de voir tous les fichiers comme modifiés. Les fichiers sensibles ne sont jamais hachés par blocs, car des hachages simples par bloc divulgueraient ce que le HMAC protège. [Un test](tests/test_hmac.py) montre l'attaque : l'énumération retrouve un CPF à partir de son SHA-256, mais pas à partir de son HMAC.

## Signature sans clé (Sigstore)

Une clé privée de longue durée est le maillon le plus faible de toute chaîne de signature : elle peut fuiter, elle doit être renouvelée, et chaque vérificateur a besoin d'une copie de la moitié publique. Avec `--sigstore`, il n'y a aucune clé :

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

Fonctionnement : l'autorité de certification de Sigstore (Fulcio) délivre un certificat valable une dizaine de minutes qui lie une paire de clés fraîche à l'identité OIDC ; le manifeste est signé avec cette paire, et la signature est enregistrée dans le journal de transparence public de Sigstore (Rekor). L'enveloppe du manifeste contient l'ensemble du bundle. `verify` contrôle la chaîne de certificats, la preuve d'inclusion dans le journal et la signature, puis exige que l'identité et l'émetteur du certificat soient exactement ceux fournis.

Ainsi, « qui a approuvé ce modèle ? » devient « le workflow de release sur `main` de `acme/models` », ce qui est auditable, au lieu de « quiconque possédait `approver.key` ». Le journal (`modeloath ledger verify`) accepte les mêmes options `--cert-identity`, tout comme `watch` et le plugin pytest (`--modeloath-cert-identity`, `--modeloath-cert-oidc-issuer`).

> **Confidentialité :** l'identité du signataire (une adresse e-mail, pour une personne) est écrite dans un journal **public**. Signez depuis un workflow de CI ou un compte d'équipe si cela compte pour vous.

## Surveiller les exécutions longues

`verify` contrôle un instant précis. Un entraînement dure des heures, et un jeu de données remplacé en cours de route puis remis en place passerait une vérification avant et après. `watch` vérifie, puis continue de surveiller pendant l'exécution d'une commande :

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

Un fichier qui a dévié ne serait-ce qu'une fois maintient l'exécution en échec, même une fois restauré. `--kill-on-change` arrête la tâche dès la première déviation ; sans cette option, la tâche se termine et modeloath renvoie `1`. Sinon, modeloath renvoie le code de sortie de la commande elle-même. Avec `--ledger`, chaque événement est consigné dans un rapport d'exécution signé.

Il interroge la taille et la date de modification, et ne re-hache que ce qui a été touché : aucune dépendance supplémentaire, et cela fonctionne sur les systèmes de fichiers réseau où les notifications de changement ne sont pas fiables. Les limites sont décrites dans le [modèle de menace](docs/THREAT_MODEL.md).

### Codes de sortie (pour les contrôles CI)

| Code | Signification |
|---|---|
| `0` | Signature valide et tous les fichiers correspondent |
| `1` | Fichiers modifiés, ajoutés ou supprimés (`scan` : contenu dangereux trouvé) |
| `2` | Signature invalide, ou signée par une clé non approuvée |
| `3` | Erreur d'utilisation (clé manquante, manifeste mal formé, scellement refusé) |

`--json` produit un rapport lisible par machine ; `--summary-file PATH` ajoute en plus un résumé markdown (par exemple à `$GITHUB_STEP_SUMMARY`).

## Bloquer vos exécutions de tests (plugin pytest)

L'installation de modeloath enregistre un plugin pytest. Il ne fait rien tant que vous ne lui indiquez pas un répertoire scellé :

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **Avant l'exécution de tout test**, chaque répertoire `--modeloath-verify` est contrôlé. Si l'un échoue, pytest s'arrête et aucun test ne s'exécute.
2. **Après l'exécution**, les répertoires sont de nouveau vérifiés. Un fichier modifié *pendant l'exécution des tests* fait échouer la session, même si tous les tests ont réussi.
3. **Avec `--modeloath-ledger`**, un rapport d'exécution signé est ajouté à un journal de preuves, y compris pour les exécutions refusées.

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

Les mêmes réglages fonctionnent depuis `pytest.ini` (`modeloath_verify`, `modeloath_pubkey`, `modeloath_ledger`, `modeloath_run_key`). Une fixture `modeloath_manifests` fournit aux tests les manifestes vérifiés, afin que les résultats puissent citer précisément les artefacts sur lesquels ils ont été exécutés.

## Journal de preuves

Chaque rapport d'exécution consigne les artefacts (condensat du manifeste, racine de Merkle, signataire), s'ils ont été vérifiés avant et après l'exécution, le nombre de tests, la machine et l'heure. Il est signé avec la **clé de l'exécuteur** (distincte de celle de l'approbateur) et stocke le condensat de l'entrée précédente : le journal est donc une chaîne de hachages :

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

Modifier, supprimer ou réordonner une entrée passée rompt la chaîne à partir de ce point. Re-signer une entrée modifiée n'y change rien : l'entrée *suivante* pointe toujours vers l'originale. Réécrire aussi toutes les entrées suivantes, ou supprimer les plus récentes, n'est détectable que par rapport à un condensat de tête conservé hors de portée de l'exécuteur (`--expect-head`).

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

Le job échoue tant que le répertoire ne correspond pas à son manifeste signé, et le résultat apparaît dans le résumé du job. Les entrées parviennent au shell via des variables d'environnement, jamais via une expansion `${{ }}` dans le script : un nom de répertoire piégé ne peut donc pas injecter de commandes.

Ce dépôt l'utilise lui-même : la [CI](.github/workflows/ci.yml) vérifie la [release de démo](examples/demo-release) scellée, **empoisonne une réponse de son jeu d'évaluation et exige que l'action échoue**, puis exécute [une évaluation d'exemple](examples/test_demo_eval.py) derrière le contrôle pytest. À chaque push, un job **sans clé** scelle la démo avec l'identité OIDC propre au workflow, la vérifie via la CLI et l'action, et exige qu'une identité différente et un fichier altéré soient rejetés. La démo a été scellée par [une clé jetable](examples/make_demo.py) dont la moitié privée a été détruite : personne ne peut donc la re-signer.

## Fonctionnement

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

Choix de conception qui méritent d'être soulignés :

- **Arbre de Merkle à séparation de domaines.** Les feuilles et les nœuds internes utilisent des préfixes différents (comme dans Certificate Transparency) : une feuille ne peut donc jamais être présentée comme un nœud interne. Chaque feuille lie le *chemin* du fichier à son condensat, de sorte que l'échange des contenus de deux fichiers est détecté.
- **Les exclusions sont signées.** Les motifs `--exclude` sont stockés dans le manifeste signé. Le vérificateur n'accepte jamais d'exclusions depuis la ligne de commande : personne ne peut donc dissimuler un fichier planté au moment de la vérification.
- **Pas de liens symboliques, pas de traversée de chemins.** Les liens symboliques et les jonctions sont refusés, et les chemins du manifeste sont validés même lorsque la signature est valide.
- **Le scanner de pickle ne désérialise jamais.** Il parcourt les opcodes avec `pickletools`, en résolvant `GLOBAL`, `STACK_GLOBAL` et les chaînes mémoïsées, et prend en charge les checkpoints zip de PyTorch ainsi que les anciens pickles bout à bout. Les fonctions ML connues (`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict`, ...) sont autorisées ; `os`, `subprocess`, `builtins.eval`, etc. sont signalés comme dangereux ; tout le reste donne un avertissement.
- **Les secrets restent hors d'argv.** La phrase secrète de la clé provient de `MODELOATH_KEY_PASSPHRASE`, jamais d'une option qui finirait dans l'historique du shell.

Consultez [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) pour savoir contre quoi `modeloath` protège, et contre quoi il ne protège pas.

## Tests

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

La suite (plus de 200 tests) couvre :

- **Les vecteurs SHA-256 NIST FIPS 180-2**, y compris le message d'un million de `a`, traité en flux avec des tailles de blocs qui franchissent les frontières de bloc.
- **Les scénarios d'altération :** fichiers modifiés, modifiés à taille identique, ajoutés, supprimés et renommés ; un attaquant qui modifie à la fois un fichier et son condensat dans le manifeste ; clés non approuvées ; identifiant de clé forgé ; exclusions élargies ; traversée de chemins dans un manifeste correctement signé.
- **Les checkpoints malveillants :** charges utiles `os.system` dans les protocoles pickle 0, 2, 4 et 5, dans des archives zip PyTorch et dans des anciens pickles concaténés ; en-têtes safetensors mal formés ou qui se chevauchent.
- **Les tests par propriétés (Hypothesis) :** pour tout contenu de fichier, l'inversion d'un seul bit est détectée.
- **Le plugin pytest, via des sessions pytest internes (`pytester`) :** les releases altérées bloquent tous les tests, les signataires non approuvés sont refusés, un test qui modifie un jeu de données en cours d'exécution fait échouer la session, et les exécutions refusées comme terminées arrivent toutes deux dans le journal.
- **Les attaques sur le journal :** entrées modifiées, re-signées, supprimées, réordonnées et injectées, mauvaise clé, et queue tronquée avec et sans `--expect-head`.
- **La localisation par blocs :** blocs modifiés adjacents et éloignés, troncature, en-tête safetensors corrompu, tenseur modifié nommé, et une propriété Hypothesis : pour toute taille de fichier et tout octet inversé, le bloc et la plage d'octets signalés contiennent cet octet.
- **Le mode HMAC :** aucun hachage simple de contenu sensible nulle part dans le manifeste, clés manquantes et erronées, et une démonstration de force brute.
- **La localisation par tenseur :** chaque tenseur d'un modèle est nommé lorsque ses octets changent, deux tenseurs à la fois, un en-tête modifié, des tenseurs renommés et injectés, un fichier qui n'est plus du safetensors, et une propriété Hypothesis : pour toute disposition de tenseurs et tout octet inversé, exactement le tenseur contenant cet octet est signalé.
- **La signature sans clé :** un faux Sigstore (une autorité locale qui applique les mêmes règles d'identité) couvre toute la mécanique : mauvaise identité, mauvais émetteur, revendication d'identité forgée, manifeste modifié, manifestes sans clé face à une confiance fondée sur des clés et inversement, un journal sans clé, ainsi que les options de la CLI et du plugin. Le vrai aller-retour avec Sigstore s'exécute en CI avec l'identité propre au workflow.
- **Les fichiers du dépôt :** le workflow de CI et l'action doivent être du YAML valide, le job sans clé doit pouvoir obtenir un jeton OIDC, et aucune entrée de l'action ne doit être expansée dans un script shell.
- **Le mode watch :** fichiers modifiés, modifiés à taille identique, ajoutés, supprimés, touchés mais inchangés, et modifiés puis restaurés ; un vrai processus enfant qui modifie un jeu de données en cours d'exécution, `--kill-on-change`, la propagation du code de sortie, et une commande qui ne démarre jamais parce que le sceau est rompu.

## Vérifier une release de modeloath

modeloath scelle ses propres releases. Le [workflow de release](.github/workflows/release.yml) construit le wheel et le sdist, les scelle sans clé avec sa propre identité GitHub, les vérifie, et joint `modeloath-release.manifest.json` à la release GitHub. Pour contrôler les fichiers que vous avez téléchargés dans `dist/` :

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.3.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## Feuille de route

- [x] Plugin `pytest` et GitHub Action qui bloquent une exécution lorsque la vérification échoue
- [x] Rapport d'exécution signé reliant le manifeste, les résultats des tests, la machine et l'heure, chaîné par hachage d'une exécution à l'autre
- [x] Nouvelle vérification après une exécution de tests (les changements survenus pendant l'exécution font échouer la session)
- [x] Mode `watch` : détecter les changements pendant les longs entraînements ou évaluations
- [x] Condensats par bloc qui localisent les octets modifiés d'un gros fichier
- [x] Condensats par tenseur qui nomment exactement les tenseurs safetensors modifiés
- [x] Mode HMAC pour les petits fichiers sensibles à faible entropie, dont les hachages simples pourraient être forcés par brute force
- [x] Signature sans clé avec Sigstore (identité OIDC, certificat de courte durée, journal de transparence public)
- [ ] Ancrer la tête du journal dans un journal de transparence, afin qu'une queue supprimée soit détectable sans `--expect-head`
- [ ] Politique de fraîcheur : rejeter les manifestes plus anciens qu'un âge donné, ou plus anciens que le dernier manifeste vu

## Contribuer

Les issues et les pull requests sont les bienvenues ; consultez [CONTRIBUTING.md](CONTRIBUTING.md). Vous avez trouvé un moyen de faire passer des fichiers altérés à travers `verify` ? Merci de le signaler en privé, comme décrit dans [SECURITY.md](SECURITY.md). Les changements sont listés dans [CHANGELOG.md](CHANGELOG.md).

## Licence

[MIT](LICENSE)
