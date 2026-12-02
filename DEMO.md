<!-- ©AngelaMos | 2026 -->

# V_Scanner — demonstração do Grupo 2

Scanner de vulnerabilidades em dependências Python, escrito em Go.
O projeto parte do Angela e consulta OSV.dev e PyPI.

## Problema: segurança da cadeia de dependências

Um projeto pode utilizar bibliotecas com vulnerabilidades conhecidas,
mesmo sem modificar seu próprio código. Além disso, novos avisos podem
ser publicados para versões que já estavam instaladas.

O V_Scanner permite consultar essas vulnerabilidades, visualizar sua
severidade e acompanhar mudanças de risco entre execuções.

## Funcionalidades adicionadas pelo grupo

A entrega contempla os seguintes desafios:

| Desafio | Funcionalidade | Situação |
|---|---|---|
| 1 | Severidade com cor de fundo e respeito a `NO_COLOR` | Integrado; cores demonstradas no GIF do scan |
| 2 | Estatísticas do cache: hits, misses, tamanho e idade | Integrado e demonstrado |
| 3 | Saída estruturada com `--json` e `--json-compact` | Integrado; `--json` demonstrado |
| 4 | Leitura de `requirements.in` e orientação sobre `pip-compile` | Integrado; leitura demonstrada |
| 7 | Monitoramento periódico com estado persistente e alertas de mudanças | Integrado e demonstrado |


## Executar o projeto

Os comandos abaixo são para Linux, macOS ou Ubuntu no WSL, executados
na raiz do repositório.

Pré-requisitos:

- Go compatível com o `go.mod`;
- acesso à internet para as consultas às APIs;
- Bash e `jq` para executar o roteiro do monitor.

Compile a versão deste repositório:

```bash
mkdir -p bin
go build -o bin/angela ./cmd/angela
```

Consulte os comandos disponíveis:

```bash
./bin/angela --help
```

## Demonstração 1 — scan e saída JSON

O scan lê um arquivo de dependências e mostra as vulnerabilidades
conhecidas encontradas nas versões consultadas:

```bash
./bin/angela scan \
  --file testdata/monitor/requirements-v1.txt
```

Para consumir o resultado em scripts ou outras ferramentas:

```bash
./bin/angela scan \
  --file testdata/monitor/requirements-v1.txt \
  --json | jq '.summary'
```

A saída JSON não inclui banner, spinner nem códigos de cores.
A opção `--json-compact` produz JSON em uma única linha.

![Scan de vulnerabilidades e resumo em JSON](assets/demo-scan-json.gif)

A gravação mostra as severidades com as novas cores, incluindo
fundo vermelho para `CRITICAL`, e o resumo estruturado em JSON.

Para desabilitar as cores, utilize a opção global `--no-color`
ou a variável de ambiente `NO_COLOR=1`.

O GIF tem aproximadamente 15 segundos.

## Demonstração 2 — estatísticas e requirements.in

O arquivo `testdata/requirements.in` contém as dependências diretas
do projeto, com comentários e intervalos de versões.

Consulte as atualizações sem modificar o arquivo:

```bash
./bin/angela check --file testdata/requirements.in
```

Repita a consulta para exercitar o reaproveitamento do cache:

```bash
./bin/angela check --file testdata/requirements.in
```

Veja as estatísticas:

```bash
./bin/angela stats
```

O comando também está disponível como `./bin/angela cache stats`.

![Estatísticas do cache e leitura de requirements.in](assets/demo-stats-requirements.gif)

A gravação mostra três pacotes consultados e, ao final, nove hits
e três misses acumulados, correspondentes a 75% de aproveitamento
em doze consultas. Os valores dependem do histórico do cache local.

O comentário no arquivo orienta a regeneração das versões fixadas
com `pip-compile requirements.in`. O GIF demonstra a leitura do `.in`
e as estatísticas; não executa o `pip-compile`.

O GIF tem aproximadamente 12 segundos.

## Demonstração 3 — monitor e mudanças de risco

Execute:

```bash
bash scripts/demo-monitor.sh
```

O script compila o Angela e usa um diretório temporário com um único
arquivo de dependências e um único arquivo de estado. Cada etapa
executa um novo processo com `monitor --once`.

| Etapa | Mudança | Resultado observado na gravação |
|---|---|---|
| 1 | Django 3.2.0 e Requests 2.25.0 | Baseline com 42 vulnerabilidades |
| 2 | Nenhuma alteração | Nenhum alerta repetido |
| 3 | Adição de Jinja2 2.11.0 | 5 alertas novos, somente do Jinja2 |
| 4 | Django atualizado para 6.1.3 | 38 vulnerabilidades resolvidas |
| 5 | Novo processo com o mesmo estado | Nenhum alerta repetido |
| 6 | Remoção de uma entrada do estado local | Exatamente 1 alerta novo |

![Monitor com persistência e comparação entre rodadas](assets/demo-monitor.gif)

A execução gravada no Ubuntu/WSL completou as seis etapas em
18 segundos. Uma execução anterior no Git Bash levou 30 segundos.

As contagens refletem as respostas do OSV no momento das consultas
e podem mudar. O script verifica os resultados de cada etapa e
interrompe se encontrar um comportamento inesperado.

### Simulação de um aviso recém-publicado

Na última etapa, o script usa `jq` para remover uma entrada do
estado temporário. A versão da dependência permanece igual.

Como o aviso continua presente na resposta do OSV, o monitor
passa a reconhecê-lo como novo em relação ao estado local.

Essa é uma simulação: o script não publica nem modifica avisos
no OSV.

## Decisões técnicas

### Identidade e deduplicação

Cada ocorrência é identificada pela combinação:

```text
pacote-normalizado@versão#Vuln.ID
```

O nome do pacote é normalizado com `pypi.NormalizeName`.
O identificador principal do OSV é utilizado porque os aliases
associados a uma vulnerabilidade podem mudar.

Uma chave presente na rodada atual e ausente no estado é nova.
Uma chave presente no estado e ausente na rodada atual é resolvida.

Na troca de versão, a camada de apresentação do monitor também
identifica avisos que continuam afetando o pacote, evitando
apresentá-los como uma correção seguida de um risco novo.

### Versões fixadas

Os arquivos da demonstração utilizam `==` para tornar explícita
a versão consultada. Isso evita confundir um intervalo permitido
com uma versão efetivamente instalada.

### Persistência e escrita atômica

O estado registra `schema_version`, `file`, `last_scan` e `known`.
Cada ocorrência mantém sua data `first_seen` entre rodadas.

A gravação utiliza arquivo temporário no mesmo diretório e
`Rename`, com permissão `0o600`. Arquivos corrompidos produzem
um erro claro e não são apagados automaticamente.

### Falhas e limite de taxa

Uma falha na consulta não transforma os avisos anteriores em
resolvidos: o monitor preserva o estado.

O modo periódico usa intervalo padrão de uma hora e mínimo de
um minuto. A opção `--once` permite executar rodadas isoladas
para demonstrações e integração contínua.

## Validação

O `Justfile` disponibiliza:

```bash
just test
just lint
```

Essas tarefas executam, respectivamente:

```bash
go test -race ./...
golangci-lint run --timeout=5m
```

No desenvolvimento do núcleo e do cenário do monitor:

- os testes do projeto passaram;
- o núcleo passou com `-race` e 87,7% de cobertura;
- o lint terminou com `0 issues`;
- as seis etapas do roteiro do monitor passaram.

O workflow `.github/workflows/ci.yml` verifica build, testes com
`-race` e lint em pull requests e em pushes para a `main`.

Após integrar as funcionalidades, `go test -race ./...` passou
e `golangci-lint run` terminou com `0 issues`.


## Segurança e limites

As consultas de vulnerabilidades e metadados de pacotes utilizam
as APIs públicas OSV.dev e PyPI. Os nomes e versões consultados
são enviados aos serviços correspondentes.

A demonstração não explora as vulnerabilidades nem instala os
pacotes Python usados como exemplos. Ela lê arquivos de dependências
e consulta os avisos conhecidos.

O roteiro usa estado temporário e o remove ao terminar.
Não utiliza credenciais nem uma base privada de vulnerabilidades.

A ausência de avisos em uma consulta não garante ausência de falhas.
A ferramenta depende da disponibilidade e da cobertura das bases
consultadas.

## Conclusões

### Resultados

- Os cinco desafios do escopo (1, 2, 3, 4 e 7) estão integrados
  na `main` e aparecem nos três GIFs acima.
- O roteiro do monitor verifica sozinho as seis etapas e para
  se alguma contagem fugir do esperado.
- Testes com `-race` e lint rodam no CI a cada pull request.

### O que aprendemos

- Um aviso de vulnerabilidade é um alvo móvel: o mesmo arquivo
  de dependências pode ficar inseguro sem nenhuma mudança no
  código. Por isso o monitor guarda estado e compara rodadas.
- Definir primeiro o contrato JSON (`Report`) permitiu que o
  monitor, a saída `--json` e os testes fossem feitos em paralelo
  pelos três integrantes.
- Escolher a chave de deduplicação (`pacote@versão#ID`) foi a
  decisão central: ela define o que conta como alerta novo,
  repetido ou resolvido.

### Limites do escopo

- O monitor trata apenas arquivos com versões fixadas (`==`).
  Intervalos como `>=` não indicam qual versão está instalada.
- Os alertas são impressos no terminal e no log; não há envio
  por e-mail, Slack ou webhook.
- Os desafios 5 (dependências transitivas), 6 (SBOM) e 8 (base
  privada) ficaram fora do escopo do grupo.

### Próximos passos

- Resolver dependências transitivas para que o scan e o monitor
  enxerguem o grafo completo, não só as dependências diretas.
- Enviar os alertas do monitor para um webhook.
- Gerar um SBOM (CycloneDX) a partir do mesmo `Report` usado
  pela saída JSON.
