# vgate

Ferramenta de verificação pra pipelines onde alguém — pessoa ou agente — afirma
ter lido um arquivo, rodado um teste ou tomado uma decisão, e você precisa que
essa afirmação seja checável depois, não só uma promessa.

O princípio é um só: toda afirmação é ancorada no `sha256` do conteúdo. mtime não
entra, porque mtime muda com `touch`, reseta em checkout e não muda numa edição
in-place que preserva o timestamp. Hash de bytes é a única coisa que responde "é
exatamente isto que eu verifiquei?" entre máquinas e clones.

Sem dependências de runtime. Python 3.9+.

## Os três módulos

Dá pra usar os três juntos ou cada um sozinho.

### Gate

Você registra o que leu e os checks que rodou; na hora do ship, o gate relê tudo
do disco e recusa se algo saiu do lugar.

```python
from vgate import Gate, ShipBlocked

gate = Gate("deploy", evidence_path=".vgate/deploy.json")

gate.read_text("src/api.py")                      # lê e grava o fingerprint
gate.check("tests", passed=True, detail="42 passed", sources=["src/api.py"])

try:
    gate.ship(require=["tests"])
except ShipBlocked as e:
    for v in e.violations:
        print(v)
    raise
```

Um ship é bloqueado por: `stale_source` (arquivo mudou desde a leitura),
`missing_source` (sumiu), `failed_check`, `unbacked_check` (um check cita arquivo
que nunca foi lido) ou `missing_check` (algo pedido em `require=[...]` não rodou).

O JSON de evidência é portável, então o mesmo veredito roda num passo de CI:

```bash
python -m vgate verify .vgate/deploy.json --root . --require tests
#   0 = evidência bate   ·   1 = bloqueado (violações no stderr)   ·   2 = erro de uso
python -m vgate show .vgate/deploy.json
```

### Ledger

Log append-only de decisões no formato `goal / uncertainty / check / evidence /
next`. Cada entrada carrega o hash da anterior, então remover ou editar qualquer
registro antigo quebra a cadeia e é detectado.

Sozinho, o ledger só exige que a evidência exista no disco. Pareado com um `Gate`
ele fica mais rígido: a citação é recusada no momento do registro se o arquivo não
tiver passado pelo gate, e o `verify()` dobra a auditoria de staleness — ou seja,
uma decisão cujo arquivo-base mudar depois também cai.

```python
from vgate import Gate, Ledger

gate = Gate("feat", evidence_path=".vgate/feat.json")
gate.read("src/api.py")

led = Ledger("decisions.jsonl", gate=gate)
led.record(
    goal="shipar add()",
    uncertainty="bate com o contrato?",
    check="li src/api.py e confirmei a assinatura",
    evidence=["src/api.py"],        # precisa ter passado pelo gate
    next="adicionar subtração",
)
led.verify()
```

```bash
python -m vgate ledger decisions.jsonl --root . --gate .vgate/feat.json
```

### RepoMap

Mapa semântico do repo com fingerprint de conteúdo. Pra cada `.py` ele guarda os
contratos (defs e classes de topo, ignorando os `_privados`), as deps (imports) e
se o arquivo é entry point. Quando o conteúdo muda, o fingerprint não bate e o
arquivo aparece como `changed`; se some, vira `missing`.

```python
from vgate import RepoMap

RepoMap.build(["src"], root=".").save("repo-map.json")
RepoMap.load("repo-map.json", root=".").check()
```

```bash
python -m vgate map build src --root . --out repo-map.json
python -m vgate map check repo-map.json --root .      # 1 se stale
```

A análise é deliberadamente rasa: só Python, só o nível de topo, via `ast`. Se o
arquivo não parseia, ele ainda é fingerprintado — perde só a parte semântica.

## Instalação

```bash
pip install -e .
# ou rode direto, sem instalar:
PYTHONPATH=. python -m vgate --help
```

## Testes

```bash
python -m unittest discover -s tests -v
```

Só stdlib, nada de instalar pytest. 38 testes, cobrindo staleness, cadeia de hash,
integração gate/ledger e os exit codes do CLI.

## Contribuindo 🤝

Issues e PRs são bem-vindos.

Achou um bug ou tem uma ideia? Abra uma issue descrevendo o caso e, se der, um
jeito mínimo de reproduzir.

## Licença

Apache-2.0 © Kaique Almeida
# VgateStaleness
