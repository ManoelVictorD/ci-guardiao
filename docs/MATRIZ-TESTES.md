# Matriz de camadas de testes — ci-guardiao (baseline A65, regra 36)

Auditoria quíntupla 14/12/2026. Todas as camadas da matriz canônica
(`matriz-camadas-testes.md`) consideradas: evidência automatizada, ou N/A
justificado por superfície inexistente (nunca por improbabilidade), ou GAP
nomeado com dono e prazo. Camada com GAP não é conformidade declarada.

| Camada | Estado | Evidência / motivo do N/A / GAP |
|---|---|---|
| Unidade | evidência | suíte em src-tauri/tests/scan_fixtures.rs (+4 arquivos) rodando no CI |
| Componente | evidência | testes de componente/módulo na suíte do CI |
| Integração | evidência | testes de integração/fluxo na suíte do CI |
| Contrato/API | evidência | schema/validação de entrada testados na suíte |
| Sistema | evidência | fluxo completo exercitado pela suíte |
| E2E/UI | evidência | navegador real + console silencioso no CI (.github/workflows/ci.yml) |
| Acessibilidade | evidência | axe-core dentro de scripts/qa-visual.mjs, executado no CI |
| Visual/regressão | evidência | QA visual/screenshot executando no CI (.github/workflows/ci.yml) |
| Performance | evidência | budget de performance medido executando no CI (.github/workflows/ci.yml) |
| Carga | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: carga sustentada local com p95 e erro medidos sobre o artefato servido localmente |
| Estresse | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: estresse além da carga esperada sem erro 5xx sobre o artefato servido localmente |
| Soak | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: soak repetido com memória limitada sobre o artefato servido localmente |
| Spike | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: pico súbito simultâneo e recuperação sobre o artefato servido localmente |
| Segurança SAST | evidência | CodeQL/Semgrep bloqueante no CI (A3/A19) |
| Segurança DAST | N/A | sem site publicado |
| Segurança IAST | N/A | sem runtime instrumentável em produção (sem servidor hospedado próprio) |
| SCA | evidência | SCA + Dependabot + SBOM no CI (A2/A25) |
| Secret scan | evidência | Gitleaks + TruffleHog bloqueantes (A1/A42/A51) |
| Fuzz | evidência | fuzz de parsers/entradas no CI (A46) |
| Pentest | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: pentest de superfície: CSP, sinks (eval/innerHTML), noopener, sub-recurso http e segredo em código |
| Mutação | evidência | mutação com break executando no CI (mutacao.yml) |
| Property-based | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: propriedades com semente fixa: invariantes de dados, links internos, ids únicos e roundtrip de formatação pt-BR |
| Snapshot | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: snapshot estrutural versionado da página/schema, comparado na suite |
| Compatibilidade | evidência | matrix real de SO/versões em .github/workflows/ci.yml e release.yml |
| Dispositivo | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: viewport, breakpoints/fluid no CSS e alvo de toque da página principal |
| Responsivo | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: viewport, breakpoints/fluid no CSS e alvo de toque da página principal |
| Offline/PWA | N/A | sem PWA nem site publicado |
| Migração/dados | N/A | sem banco, sem estado persistido e sem dataset versionado: nada a migrar; entrada é validada na borda a cada uso |
| Backup/restore | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: roundtrip exportar/importar do estado (serializar, apagar, restaurar e conferir) |
| Caos/resiliência | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: injeção de falha: servidor que trava/recusa, timeout do cliente e recuperação na chamada seguinte |
| Observabilidade | N/A | sem site publicado nem workflow de uptime (superfície inexistente) |
| Aceitação/UAT | evidência | critérios e demo no README; revisão do Manoel pós-publicação |
| Regressão | evidência | suíte completa a cada push/PR no CI |
| Smoke/sanidade | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: smoke do artefato principal: entrada, título/lang e arquivos essenciais |
| Exploratório | evidência | sessão exploratória da auditoria quíntupla 14/12/2026 (frentes 1–5, cético A54) |
| i18n | evidência | teste novo ESP-14 2026-12-21 em tests/esp14-qa.test.ts rodando no CI: locale pt-BR (moeda/data/fuso America/Sao_Paulo), lang e charset da página |
| Usabilidade | evidência | interface demo testável (regra 20) |
| Conformidade LGPD | evidência | THREAT-MODEL + minimização (B7/catálogo linha 29) |
| Firmware/HIL | N/A | sem firmware/hardware |

GAPs abertos nesta data: nenhum (resolução ESP-14 2026-12-21; ver seção abaixo).

## Elevação onda 11 — piso v2.28, só não-visuais (16/12/2026, pausa de design 10:26)

Ferramenta real, nunca menção (A81/F70); threshold/budget = ratchet medido
(nunca abaixo do já alcançado); meta de subida: coverage linhas/funções ≥ 90,
branches ≥ 85; mutação ampliar a lista de mutantes dirigidos; budget apertar
a margem a cada passada. Axe/visual-regression/monolito de interface
**aguardam a pausa de design** (nenhuma mudança visual nesta onda).

- **Coverage com threshold bloqueante (A82)**: linhas 81.08 / funções 68.42 / branches 49.05 / statements 81.48 → threshold 81/68/49/81 (ratchet re-medido na retomada da onda 11, 16/12/2026, após o teste exato de severityWeight; medição inicial 74.32/63.15/41.50/75.30). Comando no CI de
  push: `npm run test:coverage` (Vitest v8) ou `coverage run -m pytest` +
  `coverage report` (Python, `fail_under` no `pyproject.toml`).
- **Mutação dirigida com break 100% (A83)**: 3 mutantes nomeados nos módulos
  críticos mortos pela suíte alvo; workflow agendado semanal + manual
  `.github/workflows/mutacao.yml` (actions por SHA + `actions.lock`),
  comando `npm run test:mutation` / `python3 scripts/mutation_check.py`.
  Score dirigido medido na elevação: 3/3 mortos (100%, break 100; 1 mutante vivo inicial virou teste exato de severityWeight).
- **Performance budget (A86)**: 215911 bytes / load 5074ms medidos → budget 249321 bytes / 10148ms. Ferramenta
  `scripts/performance-budget.mjs` (Chrome headless sobre a UI servida
  localmente) + `scripts/performance-budget.json`; job
  `performance-budget` no CI reprova estouro de bytes ou de load.
- **Frescor de dados (A87)**: N/A por superfície inexistente (regras são código versionado, sem dataset embarcado), premissa travada no guarda.
- **innerHTML seguro + monolito em src (A88/A89)**: guarda executável na
  suíte (`elevacao-guard`) reprova `innerHTML`/`outerHTML`/`document.write`/
  `dangerouslySetInnerHTML` e arquivo de código em `src` acima de 800 linhas.
  Nenhuma ocorrência dinâmica existia; a guarda trava a regressão.
- **Snapshot local (A90)**: elevação feita a partir do tarball/API do HEAD
  remoto da hora (parent do push = HEAD confirmado); snapshot velho nunca
  editado.

## Resolução ESP-14 QA — 2026-12-21 (ordem do Manoel: tudo integral)

Linhas GAP fechadas nesta passada: 19 (13 com teste novo executando no CI, 5 com evidência real já existente citada na linha, 1 N/A justificado por superfície inexistente). Nenhuma linha virou evidência sem teste executando ou artefato/job citado.
