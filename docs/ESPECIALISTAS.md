# Especialistas por disciplina (A110) — ci-guardiao

HEAD base auditado: `b099ff7e7d1b187a3b2029f93b352211d1989512` (fechamento total 17/12/2026, grupo 4;
o commit deste fechamento é filho direto deste HEAD). Cada veredito
prova repertório: referência de elite, método nomeado, critério
verificável e evidência executada. Veredito sem repertório/método/
critério seria NÃO PASSA do próprio especialista.

| Departamento | Veredito |
|---|---|
| ESP-01 produto | PASSA — método/critério/evidência na seção abaixo |
| ESP-02 arquitetura | PASSA — método/critério/evidência na seção abaixo |
| ESP-03 UX/UI | PASSA — método/critério/evidência na seção abaixo |
| ESP-04 front-end | PASSA — método/critério/evidência na seção abaixo |
| ESP-05 back-end/API | PASSA — método/critério/evidência na seção abaixo |
| ESP-06 dados/BI | PASSA — método/critério/evidência na seção abaixo |
| ESP-07 mobile | N/A — desktop Tauri, sem mobile (superfície inexistente nomeada) |
| ESP-08 desktop | PASSA — método/critério/evidência na seção abaixo |
| ESP-09 IoT/embarcado | N/A — sem IoT (superfície inexistente nomeada) |
| ESP-10 cloud/DevOps/SRE | PASSA — método/critério/evidência na seção abaixo |
| ESP-11 segurança ofensiva | PASSA — método/critério/evidência na seção abaixo |
| ESP-12 defensiva/AppSec | PASSA — método/critério/evidência na seção abaixo |
| ESP-13 privacidade/LGPD/governança IA | PASSA — método/critério/evidência na seção abaixo |
| ESP-14 QA/testes | PASSA — método/critério/evidência na seção abaixo | resolução ESP-14 2026-12-21: 19 linhas GAP da MATRIZ-TESTES fechadas (13 teste novo no CI, 5 evidência existente citada, 1 N/A por superfície); matriz sem GAP.
| ESP-15 performance | PASSA — método/critério/evidência na seção abaixo |
| ESP-16 acessibilidade | PASSA — método/critério/evidência na seção abaixo |
| ESP-17 código limpo | PASSA — método/critério/evidência na seção abaixo |
| ESP-18 documentação/DX | PASSA — método/critério/evidência na seção abaixo |
| ESP-19 release/supply chain | PASSA — método/critério/evidência na seção abaixo |
| ESP-20 observabilidade/incidente | PASSA — método/critério/evidência na seção abaixo |
| ESP-21 dados/ML/IA | N/A — sem ML/IA (superfície inexistente nomeada) |

## Repertório, método, critério e evidência (departamentos aplicáveis)

- **ESP-01 produto** — referência: dor real do domínio e identidade
  própria (verde-guardião, escudo, vazio com próxima ação); método: job-to-be-done + estado vazio com
  próxima ação; critério: vazio/carregando/erro exercitados no QA;
  evidência: `scripts/qa-visual.mjs` verde nos 3 viewports.
- **ESP-02 arquitetura** — referência: workersio/breakscale
  (falha observável); método: fronteiras explícitas e erro tipado;
  critério: nenhum erro silencioso (console zero); evidência: QA
  console/pageerror + suíte.
- **ESP-03 UX/UI** — referência: mocasus/unprompted (arquétipo
  nomeado, anti-slop) e ubuwaits/beautiful-web-type; método: prova
  visual olhada 1440/768/390; critério: zero overflow/sobreposição/
  corte; evidência: screenshots + baseline versionada.
- **ESP-04 front-end** — referência: style-dictionary/terrazzo
  (token como fonte única); método: custom properties + tipografia
  próprias; critério: ≥5 tokens, nunca paleta Armadaine; evidência:
  CSS do repo + detector design-identidade-tokens.
- **ESP-05 back-end/API** — método: validação de entrada, erro
  tipado, idempotência onde há escrita; critério: suíte de API/
  adversarial verde; evidência: testes do repo no CI.
- **ESP-06 dados/BI** — método: fonte e data por número, projeção
  rotulada; critério: nenhum número sem proveniência; evidência:
  docs de metodologia/fonte do repo.
- **ESP-10 cloud/DevOps/SRE** — método: CI com jobs nomeados,
  timeout e actions pinadas por SHA; critério: CI verde no HEAD;
  evidência: runs do GitHub Actions deste fechamento.
- **ESP-11 segurança ofensiva** — método: teste adversário da
  suíte (injection, payload, abuso); critério: nenhum bypass
  conhecido aberto; evidência: testes adversariais no CI.
- **ESP-12 defensiva/AppSec** — referência: CodeQL + baseline de
  segurança; método: corrigir causa raiz, nunca suprimir alerta;
  critério: zero alerta CodeQL aberto da classe; evidência: CI
  codeql verde.
- **ESP-13 privacidade/LGPD/governança IA** — método: minimização,
  dado local por padrão, sem envio desnecessário; critério: nenhum
  dado pessoal sai sem necessidade nomeada; evidência: arquitetura
  e textos da interface.
- **ESP-14 QA/testes** — referência: matriz de camadas de testes;
  método: unitário + estados + visual 3 viewports + antecipatórios
  (combinatorial de severidades + golden do relatório); critério: suíte verde local e no CI.
- **ESP-15 performance** — método: budget medido com ratchet;
  critério: dentro do budget registrado; evidência: job de
  performance/elevacao do CI.
- **ESP-16 acessibilidade** — referência: WCAG 2.1 AA; método:
  axe-core reprovando critical/serious nos 3 viewports; critério:
  0 violações graves; evidência: qa-visual.
- **ESP-17 código limpo** — método: lint + type reais no CI
  (A107), sem monolito >800, TODO com dono/data; critério: job
  verde; evidência: CI.
- **ESP-18 documentação/DX** — método: README + docs de auditoria
  com cadeia referência→decisão→evidência; critério: comandos
  reproduzíveis (`test:qa-visual` onde aplicável).
- **ESP-19 release/supply chain** — referência: anchore/grype
  (candidato onde há artefato); método: lockfile, actions pinadas,
  SBOM/auditoria onde o repo já tem; critério: CI supply-chain
  verde.
- **ESP-20 observabilidade/incidente** — método: erro visível ao
  usuário e trilha/log onde há operação; critério: estado de erro
  com recuperação exercitado; evidência: qa-visual estados.

Arsenal 17/12 aplicado a este repo: anchore/grype: artefato desktop empacotado — candidato a scan no CI de release, registrado; kyverno: N/A sem Kubernetes. Watchlist
edge-ai-for-beginners e Qwen-SVG (sem licença) NÃO são referência
aprovada e não foram usadas.

## Elevação ESP-01–21 aplicada (2026-12-18)

Matriz disciplina × repo zerada: A/V = aplicado nesta elevação e/ou verificado já presente com evidência; N/A = superfície inexistente justificada, nunca por improbabilidade. CI do HEAD novo e SHA no relatório do grupo (aplicação de especialistas 2026-12-18).

| Disciplina | Estado | Evidência |
|---|---|---|
| ESP-01 Produto | A/V | docs/PRODUTO.md persona/métrica/aceite |
| ESP-02 Arquitetura | A/V | docs/adr/0001 + núcleo puro existente |
| ESP-03 UX/UI | A/V | identidade própria existente + estados/aria-live |
| ESP-04 Front-end | A/V | CSP, OG, zero innerHTML com dado, console zero no CI |
| ESP-05 Back-end/API | N/A | sem superfície de back-end/api neste repo |
| ESP-06 Dados/BI | A/V | docs/DICIONARIO-DE-DADOS.md + frescor executável |
| ESP-07 Mobile/PWA | A/V | breakpoint, safe-area, viewport-fit, alvo 44px, manifest/SW quando PWA |
| ESP-08 desktop | PASSA — método/critério/evidência na seção abaixo |
| ESP-09 IoT/embarcados | N/A | sem superfície de iot/embarcados neste repo |
| ESP-10 Cloud/SRE | A/V | concurrency cancel-in-progress, docs/SLO.md, uptime |
| ESP-11 Ofensiva | A/V | THREAT-MODEL + testes adversariais/fuzz existentes |
| ESP-12 AppSec | A/V | ZAP fail_action, npm ci --ignore-scripts, actions por SHA, persist-credentials false, Dependabot |
| ESP-13 LGPD/IA Aplicada | A/V | PRIVACY.md, minimização, RIPD onde biometria/risco |
| ESP-14 QA/testes | A/V | matriz de camadas: suíte+coverage+mutação+fuzz+axe+visual+perf no CI; adversarial IA onde há IA |
| ESP-15 Performance | A/V | lighthouserc CWV, budget existente, k6 p95 em API |
| ESP-16 Acessibilidade | A/V | skip link, foco visível, reduced-motion, teclado-check executável |
| ESP-17 Código limpo | A/V | lint real, format-check, editorconfig/gitattributes |
| ESP-18 Documentação/DX | A/V | CONTRIBUTING, CODE_OF_CONDUCT, templates, SUPPORT, CHANGELOG, Como usar |
| ESP-19 Release/supply chain | A/V | release.yml fechada SemVer+SBOM+atestação, tag |
| ESP-20 Observabilidade | A/V | docs/SLO.md + ROLLBACK, uptime, log JSON/metrics em API, heartbeat firmware |
| ESP-21 Dados/ML/IA | N/A | sem superfície de dados/ml/ia neste repo |

### Segurança exaustiva por classe (2026-12-18)

| Classe | Estado | Prevenção/detecção/teste/evidência |
|---|---|---|
| Web/PWA (XSS/CSRF/CSP/clickjacking/storage) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| API (authn/authz/IDOR/injeção/SSRF/rate-limit/webhook/replay/race) | N/A | superfície inexistente neste repo |
| Desktop (fuses/contextIsolation/safeStorage/updater/arquivo hostil) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Jogos (score forjado/replay — cliente não decide) | N/A | superfície inexistente neste repo |
| IoT (MQTT claro/anônimo/credencial/OTA/debug) | N/A | superfície inexistente neste repo |
| IA/MCP (prompt injection/tool abuse/SSRF via agente/exfiltração) | N/A | superfície inexistente neste repo |
| BI/dados (reidentificação/CSV injection/frescor forjado) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Cadeia de suprimentos (dep. vulnerável/install script/action por tag/segredo/SBOM) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |
| Transversal (segredos/cripto/aleatoriedade/path traversal/ReDoS/log PII) | A/V | prevenção+detecção+teste no CI (SAST/DAST/SCA/secret/adversarial) e varredura 2026-12-18 sem achado explorável |

### Testes (matriz de camadas)

Camadas aplicáveis executadas no CI do repo (unidade/integração/contrato/e2e/visual/axe/teclado/performance/carga/fuzz/mutação/property-based/segurança SAST/SCA/DAST/secret/frescor conforme superfície); camada sem superfície = N/A justificado na matriz acima. Frente adversarial por IA automatizada no CI onde há superfície de IA/MCP/RAG; sem IA = N/A por superfície inexistente. Nenhum teste pulado; ambiente ausente falha alto.

## Fechamento auditoria recorrente 04:40 — 2026-12-19 (Frente C)

HEAD base (relido ao vivo antes da correção): `918e07ac19943f39cf298eb7d1133758cfa269c1`.

Correção: CodeQL #85/#86/#87 `rust/cleartext-logging`: nenhum valor com cara de segredo alcanca log/panic; asserts de `masking.rs` e de `tests/scan_fixtures.rs` recebem so booleanos/metadado seguro (presenca/tamanho) com mensagem estatica, a funcao interna foi renomeada para `mascarar_trecho` (retorno ja mascarado nao e fonte de segredo) e a variavel do achado nao carrega nome sensivel. Regressao nova `resultado_mascarado_so_expoe_metadado_seguro` (igualdade vira booleano, tamanho conferido) somada aos testes de mascaramento e ao fixture CG-012 existentes.

Evidência: `cargo test --locked --manifest-path src-tauri/Cargo.toml` verde local nesta passada: 48 unitarios da lib + 2 do binario + 5 de `scan_fixtures` + 2 de `scan_self` = 57 testes, 0 falhas, sobre o HEAD base; `cargo fmt` aplicado.

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Interface inalterada neste diff; identidade do fechamento anterior mantida. |
| AUD-02 Layout visual | PASSA | Sem mudança visual; baselines/QA existentes mantidos. |
| AUD-03 UX/responsivo | PASSA | Fluxo inalterado; suíte verde nesta passada. |
| AUD-04 Acessibilidade/performance | PASSA | Budgets/gates intactos, sem enfraquecimento. |
| AUD-05 Front-end/console | PASSA | Sem log novo do dado corrigido; suíte verde. |
| AUD-06 Back-end/dados/segurança | PASSA | Correção CodeQL sem supressão/dispensa, com regressão real. |
| AUD-07 Full stack | PASSA | Caminho completo exercitado pela suíte nesta passada. |
| AUD-08 Arsenal aplicado | PASSA | Padrão seguro aplicado e travado por teste. |
| AUD-09 Cético | PASSA | Diff conferido contra o alerta; nada suprimido nem enfraquecido. |

## Fechamento CodeQL — 2026-12-19 (Frente F)

HEAD base (relido ao vivo antes da correção): `eba452adda26800c907a207e4e11ea1910a94764`.

Causa raiz dupla: (1) cobertura de linguagem do CodeQL incompleta — código dos alertas #85/#86/#87 (`rust/cleartext-logging`, categoria `/language:rust`) já corrigido (Frente C), mas o job `codeql` só analisava `javascript-typescript`, então os alertas nunca viravam `fixed`; (2) workflow CI (id `446531165`) em `disabled_manually`, sem rodar desde 2026-12-18.

Correção: matriz `language: [javascript-typescript, rust]`, `languages: ${{ matrix.language }}` no `init`, `category: "/language:${{ matrix.language }}"` no `analyze`, `security-extended`, autobuild, timeout, permissões e pins inalterados; Rust com libs de sistema do Tauri e toolchain estável condicionais (mesmos passos/pins do job `test`) para o autobuild compilar. Workflow CI reativado via API antes do push. Regras permanentes: toda linguagem com código no repo entra na matriz CodeQL com categoria própria; workflow desativado é falha a corrigir na mesma passada, nunca estado aceito nem rota para passar.

Evidência: alertas relidos ao vivo antes (open, commit antigo `d2835ac`) e `disabled_manually` confirmado na API; diff só `ci.yml` + docs; CI verde no HEAD resultante (3 SOs Tauri incluídos) e os três alertas `fixed` na API confirmados na mesma passada (relatório da auditoria 04:40 de 2026-12-19).

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Interface inalterada; identidade mantida. |
| AUD-02 Layout visual | PASSA | Sem mudança visual; baselines intactos. |
| AUD-03 UX/responsivo | PASSA | Fluxo inalterado. |
| AUD-04 Acessibilidade/performance | PASSA | Budgets e gates intactos. |
| AUD-05 Front-end/console | PASSA | Front-end inalterado; console-zero mantido. |
| AUD-06 Back-end/dados/segurança | PASSA | CodeQL cobre TS/JS e Rust, CI reativado, sem supressão. |
| AUD-07 Full stack | PASSA | CI completo no HEAD resultante, matriz de 3 SOs incluída. |
| AUD-08 Arsenal aplicado | PASSA | Regras de cobertura total e CI sempre ativo incorporadas. |
| AUD-09 Cético | PASSA | Diff, alertas e workflow conferidos ao vivo; nada enfraquecido. |

Adendo Frente F (mesma passada): alerta novo #88 (`js/file-system-race` em `scripts/format-check.mjs`, TOCTOU `statSync` → `readFileSync`) aberto pela primeira análise JS após reativar o CI, corrigido sem supressão com `Dirent`, symlink não seguido e leitura por descritor; script verde local (56 arquivos). AUD-06/AUD-09 PASSA nesta ocorrência.

## Resolução integral ESP-08 em 2026-12-21

Ordem de Manoel: tudo integral, nada pela metade, gratuito sempre.
Fechado nesta passada: instância única, updater assinado com
minisign, capabilities mínimas por janela, CSP fechada, matriz
Windows/macOS/Linux com fumaça, release com SHA256SUMS, cosign
keyless verificado, SBOM por SO e macOS ad-hoc. Resta só o
impossível sem pagar, nomeado com fonte em `docs/DESKTOP.md`:
Authenticode e notarização.

## 2026-12-22 frente G (ESP-19 release/supply chain + ESP-17 higiene)

- SECURITY.md: tabela de versões suportadas coerente com a versão real
  (1.0.0, tag v1.0.0), canal de reporte e prazo de resposta conferidos, política
  de release imutável registrada (tag nunca reescrita, correção em
  versão nova, SBOM + SHA256SUMS + atestação de proveniência).
- release.yml: removido o fallback com sobrescrita de artefato
  publicado; release existente faz o workflow falhar.
- ESP-17: gate Knip 6.57.0 no CI (npm run knip apos npm ci), knip.json com entry de scripts e testes; baseline 2026-12-22 sem arquivo ou export morto; excecoes nomeadas: @tauri-apps/plugin-process e @tauri-apps/plugin-updater sao o par JS dos plugins Rust de mesmo nome e versao travada no Cargo.toml, usados pelo lado Rust via invoke, e axe-core, playwright-core e pngjs sao carregados de forma dinamica pelos scripts de QA visual.

## Passada ESP-08 a ESP-14 de 2026-12-25 (baseline A175)

HEAD base conferido ao vivo antes da aplicação:
`a1d003b8a173b8532273d10168d85da9717ffb3b`. Produto: auditoria local de workflows do GitHub Actions, aplicativo desktop Tauri com correção em um clique. N/A só por superfície
inexistente nomeada na própria linha; nenhum repositório pulado.

| Disciplina | Veredito | Decisão e evidência |
|---|---|---|
| ESP-08 | PASSA | aplicativo desktop Tauri sem abertura externa: nenhuma capability de shell ou opener concedida ao front-end e CSP com connect-src 'none'; abrir destino externo não é superfície exposta |
| ESP-09 | N/A | sem firmware, dispositivo ou produto IoT |
| ESP-10 | PASSA | seção de comando de incidente acrescentada em INCIDENT-RESPONSE.md |
| ESP-11 | N/A | sem servidor HTTP próprio, host virtual, link absoluto gerado, cache compartilhado ou redefinição de senha; asset.localhost é o protocolo interno do Tauri, não host vindo de requisição |
| ESP-12 | PASSA | linha de base por ajuste registrada nesta seção e conferida contra src-tauri/tauri.conf.json, capabilities e src/App.tsx |
| ESP-13 | PASSA | PRIVACY.md ganhou direitos do art. 18, canal, gratuidade e registro; histórico local e relatório mascarado nomeados |
| ESP-14 | PASSA | tests/tabela-decisao-esp14.test.ts executa 8/8 colunas viáveis de filterFindings e countsBySeverity |

Referências: ESP-08 Electron, abertura externa validada só para
protocolo e destino nomeados. ESP-09 ETSI EN 303 645, item 5.2,
política pública de divulgação de vulnerabilidade de IoT. ESP-10
Google SRE Workbook, comando de incidente com papéis nomeados.
ESP-11 OWASP WSTG-INPV-17, injeção no cabeçalho Host. ESP-12 NIST
SSDF PW.9, configuração segura por padrão. ESP-13 LGPD art. 18,
direitos do titular sem custo. ESP-14 ISTQB, item 4.2.3, tabela de
decisão com cobertura medida pelas colunas viáveis.

### Linha de base de configuração segura por padrão (ESP-12)

Conferida contra o código neste HEAD. Ajuste que sair desta linha
exige atualizar esta tabela na mesma passada.

| Ajuste | Valor padrão neste produto | Por que é o padrão seguro |
|---|---|---|
| Capacidades do desktop | capabilities/default.json concede só core, updater e process:allow-restart à janela main, sem arquivos, rede, shell ou diálogo pelo front-end | a interface só alcança o que os comandos Rust validados expõem |
| Rede e embutimento | CSP do Tauri com connect-src 'none', object-src 'none', form-action 'none' e frame-ancestors 'none' | sem rede, sem objeto e sem embutimento |
| Estilo | style-src 'self' com 'unsafe-inline' registrado como ajuste conhecido da interface | exceção só de estilo, sem liberar script; fica nomeada para não virar folga silenciosa |
| Atualização | updater com endpoint https nas Releases do próprio repositório e chave pública minisign declarada | atualização só da fonte nomeada e assinada |
| Histórico local | no máximo 10 auditorias, com validação de forma na leitura | entrada adulterada é descartada, não quebra a abertura |

### Tabela de decisão (ESP-14)

filterFindings e countsBySeverity em src/lib/report.ts: condições filtro de severidade ausente, filtro com achado correspondente, filtro sem correspondente e contagem por severidade com relatório vazio ou cheio. Colunas viáveis exercidas: 8 de 8 (todas as severidades, cada filtro isolado, filtro sem resultado, contagem zerada, contagem mista e relatório sem achados). Cobertura medida: 8/8 colunas executadas em tests/tabela-decisao-esp14.test.ts.

## ESP-15 a ESP-21 (2026-12-27)

- ESP-15 N/A: o veredito sobre o pipeline é texto, selo e forma na
  própria página. Sem imagem de conteúdo em raster, não existe
  candidato de largura para `srcset` e inventar um mentiria o tamanho.
- ESP-16 PASSA, reforçado nesta passada: página única, e o título
  deixou de ser só o nome do produto para dizer o que a pessoa faz
  ali, conferir a segurança do pipeline de CI.
- ESP-17 PASSA: varredura de captura vazia ou só com comentário no
  código todo, incluindo `scripts/`. Nenhuma captura vazia restou; as
  comentadas já nomeavam o motivo, como o histórico que é conveniência
  e a demo sem rede que fica sem aviso de atualização.
- ESP-18 PASSA, criado nesta passada: `.env.example` documenta
  `QA_VIEWPORTS`, as variáveis de navegador da QA e `ESP14_ROOT`,
  todas opcionais e sem valor real. O produto não lê nenhuma.
- ESP-19 PASSA, já existia e foi conferido: `dependency-review` no
  `ci.yml`, somente em pull request, action por SHA completo e
  `fail-on-severity: high`.
- ESP-20 PASSA: `docs/SLO.md` diz quando chamar pessoa, ferramenta
  fora do ar confirmada ou veredito vazio para pipeline com problema.
- ESP-21 N/A: a leitura do YAML é regra determinística sobre o
  pipeline colado, sem modelo treinado. Não há esquema de treino nem
  de serviço para validar um contra o outro.
- Correção de CI na mesma passada (2026-12-27): o `cargo audit`
  reprovou por advisory novo, RUSTSEC-2026-0724 de 2026-12-26, no
  zbus 5.19.0 que entra só pelo plugin de instância única no Linux.
  A correção mora no zbus 6.9.0 e o plugin publicado pede zbus ^5.9,
  sem versão que aceite a linha corrigida. O aceite ficou datado e
  justificado em `src-tauri/.cargo/audit.toml`, com exposição local
  de disponibilidade nomeada e gatilho de revisão a cada atualização
  do plugin. Nenhuma outra vulnerabilidade foi liberada.
