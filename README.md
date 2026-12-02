# V_Scanner

![Mode](https://img.shields.io/badge/Mode-Team-402)
![Difficulty](https://img.shields.io/badge/Difficulty-N4_Avan%C3%A7ado-orange)
![Stack](https://img.shields.io/badge/Stack-Go-00ADD8)

> Atualizador de dependências Python e scanner de vulnerabilidades rápido escrito em Go.

> [!NOTE]
> **Sucessor de:** [`Headers`](../../Individual/Headers/README.md) — da inspeção de headers HTTP para a análise da cadeia de dependências (supply chain).

_Esta é uma visão geral rápida — teoria de segurança, arquitetura e orientações completas estão nos [/learn](./learn/00-OVERVIEW.md)._

## 🎯 Objective

Construir uma ferramenta em Go que escaneia dependências Python (`pyproject.toml`, `requirements.txt` e `requirements.in`) em busca de vulnerabilidades conhecidas (CVEs) via OSV.dev, e atualiza as dependências para versões seguras e estáveis.

## 🧠 Learning Outcomes

- O que é supply chain security e por que dependências são uma superfície de ataque
- Como funciona o OSV.dev e a consulta a vulnerabilidades conhecidas
- Parsing de versões PEP 440 e filtragem de pre-releases
- Consultas paralelas ao PyPI com cache local (ETag)
- Go: CLI, parsing de arquivos, concorrência, configuração TOML
- Atualização de arquivos preservando comentários e formatação

## 💡 Caso tenha dificuldades com a base do projeto

> [!NOTE]
> Este projeto combina Go, análise de dependências e consulta a APIs. Se você travar na base, estes recursos práticos ajudam.

- [Learn Go in 1 Hour — freeCodeCamp.org](https://www.youtube.com/watch?v=YS4e4q9oBaU) — visão geral rápida de Go
- [Go CLI Tutorial — Tech With Tim](https://www.youtube.com/watch?v=ysEN5RaKOlA) — construção de ferramentas de linha de comando em Go
- [Supply Chain Security Overview — OWASP](https://youtu.be/njm1nZlrR68?si=_TQy42Zon1iYbJNz) — introdução prática ao problema de segurança de dependências

## 🛠️ Scope

### MVP

- Concluir os **Desafios 1–3 (fáceis)** em `learn/04-CHALLENGES.md`: severidade com cores, estatísticas de cache e saída `--json`.
- Manter o escaneamento via OSV.dev, a leitura dos arquivos de dependências, a análise de versões e a saída de vulnerabilidades que formam a base do projeto.
- Demonstrar cada desafio com testes automatizados e comandos reproduzíveis usando `testdata/`.

### Stretch

- **Desafios 4–6 (intermediários):** suporte a `requirements.in`, escaneamento de dependências transitivas e geração de SBOM.

### Conquer

- **Desafios 7–8 (avançados):** modo daemon de monitoramento contínuo e banco de dados de vulnerabilidades privado.
- **Desempenho:** escanear mais de 10.000 pacotes com lotes concorrentes e/ou banco local.
- **Segurança:** verificar assinaturas de pacotes e atender aos padrões do OWASP Dependency-Check.
- **Integração no mundo real:** GitHub Security Advisories e implantação como função Lambda.

## ✅ Definition of Done

- [x] `angela scan` identifica CVEs em dependências Python
- [x] `angela update` atualiza dependências preservando comentários
- [x] Parsing PEP 440 correto com filtragem de pre-releases
- [x] Consultas paralelas ao PyPI com cache funcionando
- [x] Testes automatizados passam
- [x] Completar os desafios definidos no MVP (Desafios 1–3) em `learn/04-CHALLENGES.md`

## 🧪 Validation

Compile a partir deste repositório. O `go install ...@latest` instala o Angela original, sem as funcionalidades do grupo:

```bash
mkdir -p bin
go build -o bin/angela ./cmd/angela
```

Teste com os arquivos em `testdata/` (`pyproject.toml`, `requirements.txt` e `requirements.in`):

```bash
./bin/angela scan --file testdata/pyproject.toml          # selos de severidade coloridos
NO_COLOR=1 ./bin/angela scan --file testdata/pyproject.toml
./bin/angela scan --file testdata/pyproject.toml --json   # saída estruturada
./bin/angela check --file testdata/requirements.in        # suporte a pip-tools
./bin/angela cache stats                                  # rode algumas vezes e compare
bash scripts/demo-monitor.sh                              # monitor: 6 etapas verificadas
just test                                                 # go test -race ./...
just lint                                                 # golangci-lint
```

O passo a passo completo, com os GIFs, está em [`DEMO.md`](DEMO.md).

## 🎬 Demo

Execute o scanner em um projeto Python de exemplo e explique:

- Como o OSV.dev é consultado e quais vulnerabilidades são encontradas
- Como o parsing PEP 440 funciona e por que pre-releases são filtrados
- Como as atualizações preservam comentários e formatação
- Como o cache de ETag acelera consultas repetidas

## 👥 Suggested Team Breakdown

| Workstream  | Responsabilidade                                                 |
| ----------- | ---------------------------------------------------------------- |
| **CLI**     | Interface de linha de comando, flags, comandos                   |
| **Config**  | Parsing de `.angela.toml` e `[tool.angela]`                      |
| **PyPI**    | Consultas paralelas ao PyPI, cache de ETag                       |
| **OSV**     | Consulta a vulnerabilidades via OSV.dev                          |
| **Parsing** | Parsing de `pyproject.toml`, `requirements.txt`, versões PEP 440 |
| **Update**  | Atualização de arquivos preservando comentários e formatação     |
| **UI**      | Saída de terminal, tabelas, progresso                            |

> **Dica:** defina as interfaces entre módulos primeiro (ex: formato de dados de dependência) para permitir desenvolvimento paralelo.

## Milestones

| Milestone       | Prazo estimado | Entregável (referência `learn/`)                                                    |
| --------------- | -------------- | ----------------------------------------------------------------------------------- |
| M1 — Fundação   | Semana 1       | CLI, parsing de `requirements.txt`, estrutura de dados (ver `learn/00-OVERVIEW.md`) |
| M2 — OSV        | Semana 2       | Consulta a OSV.dev e exibição de vulnerabilidades (ver `learn/01-CONCEPTS.md`)      |
| M3 — PyPI       | Semana 3       | Consultas paralelas ao PyPI, cache de ETag (ver `learn/03-IMPLEMENTATION.md`)       |
| M4 — Update     | Semana 4       | Atualização de arquivos preservando formatação (ver `learn/03-IMPLEMENTATION.md`)   |
| M5 — Integração | Semana 5       | Configuração TOML, testes, demo (ver `learn/04-CHALLENGES.md`)                      |

## 🚀 Getting Started

```bash
git clone https://github.com/souzxxx/v-scanner.git
cd v-scanner
go build -o bin/angela ./cmd/angela
./bin/angela scan --file testdata/pyproject.toml
```

> [!TIP]
> Este projeto usa o [`just`](https://github.com/casey/just) como executor de comandos. Digite `just` para ver todos os comandos disponíveis.
>
> Instalação: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Comandos

| Comando              | Descrição                                                                          |
| -------------------- | ---------------------------------------------------------------------------------- |
| `angela init`        | Inicializa um novo `pyproject.toml` com a seção `[tool.angela]`                    |
| `angela update`      | Atualiza todas as dependências Python para versões estáveis mais recentes          |
| `angela check`       | Visualiza atualizações disponíveis sem modificar os arquivos                       |
| `angela scan`        | Escaneia dependências em busca de CVEs conhecidas via OSV.dev                      |
| `angela monitor`     | Reescaneia um arquivo fixado com `==` em intervalos e alerta só sobre mudanças     |
| `angela cache stats` | Mostra entradas, tamanho, idade e taxa de acerto do cache (atalho: `angela stats`) |
| `angela cache clear` | Limpa o cache local de ETag e de versões e zera os contadores de acerto            |

Use `angela <comando> --help` para ver todas as flags e exemplos de cada comando.

### Arquivos suportados

O tipo do arquivo é escolhido pela extensão (padrão: `pyproject.toml`):

| Arquivo            | Como é lido                                                                |
| ------------------ | -------------------------------------------------------------------------- |
| `pyproject.toml`   | `[project.dependencies]` e `[project.optional-dependencies]`               |
| `requirements.txt` | Formato do pip (qualquer `*.txt`)                                          |
| `requirements.in`  | Entrada do [pip-tools](https://github.com/jazzband/pip-tools) (`*.in`)     |

No fluxo do pip-tools, a angela atualiza o `.in` (dependências de alto nível) e **não** o `requirements.txt`, que é gerado. Depois do `update`, ela lembra de rodar o `pip-compile`:

```bash
angela update --file requirements.in
pip-compile requirements.in   # regenera o requirements.txt fixado
```

Comentários, linhas de opção (`-c constraints.txt`, `-r base.in`) e o espaçamento antes de comentários inline são preservados.

### Flags comuns

| Flag                     | Onde                                         | Descrição                                                         |
| ------------------------ | -------------------------------------------- | ----------------------------------------------------------------- |
| `-v`, `--verbose`        | todos                                        | Mostra todos os detalhes das vulnerabilidades                     |
| `--min-severity <nível>` | todos                                        | Severidade mínima exibida (`critical`, `high`, `moderate`, `low`) |
| `--no-color`             | todos                                        | Desativa as cores (equivale a `NO_COLOR=1`)                       |
| `--json`                 | `scan`, `check`, `update`, `monitor`, `stats` | Saída em JSON indentado, sem banner, spinner ou cores             |
| `--json-compact`         | `scan`, `check`, `update`, `monitor`, `stats` | Saída em JSON de uma linha, para agregação de logs                |

### Severidade e cores

No `scan`, a severidade aparece como um selo de largura fixa: **CRITICAL** com fundo vermelho e **HIGH** com fundo amarelo, para saltarem aos olhos mesmo em relatórios longos. MODERATE e LOW usam só a cor do texto.

As cores são desligadas automaticamente quando a variável [`NO_COLOR`](https://no-color.org) está definida com qualquer valor, quando `--no-color` é passado ou quando a saída não é um terminal (ex.: redirecionada para arquivo). O texto e o alinhamento das colunas continuam iguais.

```bash
NO_COLOR=1 angela scan --file testdata/pyproject.toml
```

### Estatísticas do cache

`angela cache stats` mostra quantos pacotes estão em cache, o espaço em disco, a entrada mais antiga e a mais recente, a idade média e como as consultas foram atendidas nas execuções anteriores:

```
Cache Statistics
────────────────────────────────────────────
Total entries:     42
Cache size:        1.2 MB
Oldest entry:      7 days ago (requests.json)
Newest entry:      5 minutes ago (flask.json)
Average age:       2 days 4 hours

Hit rate:          83% of 120 lookups
Hits:              88
Revalidated (304): 12
Misses:            20
```

- **Hits**: entrada fresca usada sem nenhuma requisição de rede.
- **Revalidated**: entrada vencida confirmada pelo PyPI com `304 Not Modified` (ETag).
- **Misses**: nada utilizável em cache, a resposta completa foi baixada.

Os contadores ficam em `~/.angela/cache/_stats.json` e são zerados por `angela cache clear`. Uma taxa abaixo de 50% depois de várias execuções indica que o TTL de 1 hora pode ser curto para o seu uso.

## 📚 Learning Resources

| Módulo                                           | Tópico                             |
| ------------------------------------------------ | ---------------------------------- |
| [00 - Visão Geral](learn/00-OVERVIEW.md)         | Pré-requisitos e início rápido     |
| [01 - Conceitos](learn/01-CONCEPTS.md)           | Supply chain, OSV.dev, PEP 440     |
| [02 - Arquitetura](learn/02-ARCHITECTURE.md)     | Design do sistema e fluxo de dados |
| [03 - Implementação](learn/03-IMPLEMENTATION.md) | Passo a passo do código            |
| [04 - Desafios](learn/04-CHALLENGES.md)          | Ideias de extensão e exercícios    |

## 🔗 Referências externas

- Tour of Go — https://go.dev/tour/
- OSV.dev docs — https://osv.dev/
- PEP 440 — https://peps.python.org/pep-0440/

---

@CarterPerez-dev | Copyright (C) 2026 Murilo Miacci
