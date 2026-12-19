# Auditoria especializada — 9 auditores (17/12/2026)

Data: 2026-12-17 (passada das 05:30 -03). HEAD auditado: `b59763ce1f4cdf9145f7da0fb7f23908f702f614`.
Método: captura desktop/tablet/mobile com `capturar.py` olhada com rubrica
(sobreposição, fora de card, corte, overflow, vazio preso, `[object`, datas
pt-BR), axe-core, assinatura de layout de `auditores.py` comparada aos
vizinhos do lote, percurso de usuário exercido no navegador, suíte do repo
antes/depois. Evidência bruta (screenshots, JSON de captura/axe/percurso,
assinaturas) em `hidden_files/auditoria-especializada-2026-12-17-0530/evidencia (goal seven-per-day-github-projects-program)/ci-guardiao/` e arquivos do lote na mesma pasta.

Defeitos encontrados e corrigidos: (1) mobile — botão **Escanear cortado** na borda e título quebrando ("CI / Guardião"): item de grid sem `min-width:0` + header sem wrap; (2) fora do app desktop, "Carregar exemplo vulnerável" vazava `TypeError: Cannot read properties of undefined (reading 'invoke')` cru em inglês — agora detecta o ambiente Tauri e orienta em pt-BR. Regressões em `tests/elevacao-guard.test.ts`; setup de teste declara o marcador Tauri (invoke mockado).

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 design/personalidade | PASSA | Identidade própria: guardião verde, escudo, achados com nota/conceito; assinatura × vizinhos máxima 0,171 (caixa-split) |
| AUD-02 layout visual | PASSA | Antes: botão cortado no mobile (corrigido). Depois: overflowX=0 nos 3, `depois-mobile.png` olhado sem corte/sobreposição |
| AUD-03 UX/navegação | PASSA | Percurso exercido: exemplo vulnerável fora do desktop agora orienta em pt-BR sem erro cru; estado vazio "Nenhuma varredura ainda" claro; no desktop, varredura→achados→correção em 1 clique (testes App) |
| AUD-04 acessibilidade/performance | PASSA | axe 0 violações; budget `test:performance` 216.140/249.321 bytes, load 1.204ms |
| AUD-05 front-end/console | PASSA | Console 0 nos 3 viewports; sem innerHTML; histórico local validado por forma (entrada adulterada descartada) |
| AUD-06 back-end/segurança | PASSA | 16/16 testes (14 antes + 2 regressões); regras mapeadas a OWASP Top 10:2025, leitura local de workflows, correção com backup; zizmor como referência de detecção |
| AUD-07 full-stack | PASSA | Front↔núcleo Rust via invoke Tauri exercido com mock nos testes (varredura, erro, correção); limitação registrada: binário desktop real não executado nesta passada |
| AUD-08 arsenal/referências | PASSA | arsenal consultado nesta passada: `referencias-github-arsenal.md` (a11yproject, OWASP CheatSheetSeries, awesome-design-systems) e `dashboards-modernos-referencias-ideias.md` (KPI com contexto, torre de controle); README/docs citam zizmor e OWASP → decisão: camada pt-BR com correção, não fork → evidência: catálogo de regras com mapa OWASP em `docs/architecture.md` |
| AUD-09 cético independente | NÃO PASSA — aguardando cético independente | Outro agente re-audita do zero com a folha de contato |

Testes: 14/14 antes, 16/16 depois.

## AUD-09 — cético independente (17/12/2026, segunda verificação)
Independência: agente diferente de quem auditou/corrigiu AUD-01..08; fonte viva conferida antes da leitura deste documento (tarball do HEAD remoto `99bd474d51aa4b23810fb4007ea82213a9e73a3a`, captura própria nos 3 viewports quando há UI, suíte rodada, folha de contato desktop/mobile olhada procurando gêmeo/arquétipo repetido).
Tentativas de refutação:
- AUD-02 captura própria 3 viewports: overflowX=0, console 0, botão Escanear íntegro no mobile (corte anterior não reproduz)
- AUD-01 folha de contato: guardião verde/escudo próprio, sem gêmeo
- AUD-06/07 suíte: 1 timeout sob paralelismo de vários lotes (ENOSPC transitório no mesmo período); reexecução sequencial 16/16 verdes — falha de ambiente, não do código
- AUD-05 sem innerHTML na varredura de src
Nenhuma refutação prosperou: cada PASSA/N/A de AUD-01..08 se sustenta na evidência própria do cético.
| AUD-09 cético independente | PASSA | Tentativas de refutação registradas acima; folha de contato olhada; independência registrada |


## Matriz de cobertura de estudo (A108) — fechamento 17/12/2026

| Contemplado | Inserido agora | Evidência |
|---|---|---|
| QA visual 3 viewports, axe, console zero, estados | `scripts/qa-visual.mjs` + baseline `tests/visual-baselines/` no CI | screenshots 1440/768/390 olhados; axe critical/serious = 0 |
| Identidade própria | verde-guardião, escudo, vazio com próxima ação | folha de contato do grupo 4 comparada entre irmãos |
| Arsenal 17/12 (345→374) | anchore/grype: artefato desktop empacotado — candidato a scan no CI de release, registrado; kyverno: N/A sem Kubernetes | decisão registrada; watchlist sem licença não usada |
| Testes antecipatórios (A109) | combinatorial de severidades + golden do relatório | suíte do repo, verde local e no CI |
| Código limpo (A107) | lint + type reais no CI, sem monolito >800, sem TODO órfão | job de CI do repo |

Cadeia referência→decisão→evidência: referência (arsenal 17/12 e
baseline A92–A110) → decisão (acima, por tipo de projeto) →
evidência (QA visual, axe, console zero, estados exercitados e CI
verde no HEAD resultante deste fechamento; HEAD base b099ff7e7d1b187a3b2029f93b352211d1989512).

## Fechamento auditoria recorrente 04:40 — 2026-12-19 (Frente C)

HEAD base (relido ao vivo antes da correção): `918e07ac19943f39cf298eb7d1133758cfa269c1`.

Correção: CodeQL #85/#86/#87 `rust/cleartext-logging`: nenhum valor com cara de segredo alcanca log/panic; asserts de `masking.rs` e de `tests/scan_fixtures.rs` recebem so booleanos/metadado seguro (presenca/tamanho) com mensagem estatica, a funcao interna foi renomeada para `mascarar_trecho` (retorno ja mascarado nao e fonte de segredo) e a variavel do achado nao carrega nome sensivel. Regressao nova `resultado_mascarado_so_expoe_metadado_seguro` (igualdade vira booleano, tamanho conferido) somada aos testes de mascaramento e ao fixture CG-012 existentes.

Evidência: `cargo test --locked --manifest-path src-tauri/Cargo.toml` verde local nesta passada: 48 unitarios da lib + 2 do binario + 5 de `scan_fixtures` + 2 de `scan_self` = 57 testes, 0 falhas, sobre o HEAD base; `cargo fmt` aplicado.

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Sem mudança de interface neste diff; identidade própria do fechamento anterior mantida (folha de contato e `docs/DESIGN.md`). |
| AUD-02 Layout visual | PASSA | Sem mudança visual neste diff; baselines e QA visual existentes no CI sem alteração de layout. |
| AUD-03 UX/responsivo | PASSA | Fluxo do usuário inalterado; suíte do repo verde nesta passada (evidência acima). |
| AUD-04 Acessibilidade/performance | PASSA | Nenhum elemento/budget alterado; gates existentes mantidos sem enfraquecimento. |
| AUD-05 Front-end/console | PASSA | Nenhum log novo do dado corrigido; suíte verde nesta passada. |
| AUD-06 Back-end/dados/segurança | PASSA | Correção CodeQL descrita acima, sem supressão nem dispensa; regressão real na suíte. |
| AUD-07 Full stack | PASSA | Caminho completo exercitado pela suíte do repo nesta passada. |
| AUD-08 Arsenal aplicado | PASSA | Padrão seguro da classe aplicado ao código (não só documentado) e travado por teste de regressão. |
| AUD-09 Cético | PASSA | Diff conferido arquivo a arquivo contra o alerta; nenhuma supressão, nenhum gate/budget enfraquecido. |

## Fechamento CodeQL — 2026-12-19 (Frente F)

HEAD base (relido ao vivo antes da correção): `eba452adda26800c907a207e4e11ea1910a94764`.

Causa raiz dupla: (1) cobertura de linguagem do CodeQL incompleta — o código dos alertas #85/#86/#87 (`rust/cleartext-logging`, categoria `/language:rust`) já estava corrigido (Frente C), mas o job `codeql` só analisava `javascript-typescript`; sem análise Rust no HEAD novo, o GitHub mantém os alertas abertos indefinidamente. (2) O workflow CI (id `446531165`) estava `disabled_manually` (última run em 2026-12-18, failure), então nem a análise existente rodava.

Correção: job `codeql` em matriz `language: [javascript-typescript, rust]`, `init` com `languages: ${{ matrix.language }}`, `analyze` com `category: "/language:${{ matrix.language }}"`, suíte `security-extended`, autobuild, timeout, permissões mínimas e pins por SHA inalterados; para Rust, passos condicionais com as libs de sistema do Tauri e a toolchain estável (mesmos do job `test`, pins já registrados no `actions.lock`) para o autobuild compilar o crate. Workflow CI reativado via API (`PUT /repos/ManoelVictorD/ci-guardiao/actions/workflows/446531165/enable`) antes do push, para o push disparar o CI. Nenhuma supressão, dispensa ou enfraquecimento de gate; workflow nunca é desativado para passar.

Evidência: alertas #85/#86/#87 relidos ao vivo antes da correção (open, instância mais recente em commit antigo `d2835ac`, categoria `/language:rust`) e estado `disabled_manually` do workflow confirmado na API; diff restrito a `.github/workflows/ci.yml` e docs; fechamento confirmado na mesma passada pelo CI verde no HEAD resultante (matriz de 3 SOs do Tauri incluída) e pela transição dos três alertas para `fixed` na API de code scanning (registro no relatório da auditoria 04:40 de 2026-12-19).

| Auditor | Veredito | Evidência |
|---|---|---|
| AUD-01 Design/personalidade | PASSA | Sem mudança de interface neste diff; identidade própria mantida. |
| AUD-02 Layout visual | PASSA | Sem mudança visual; baselines e QA visual existentes intactos. |
| AUD-03 UX/responsivo | PASSA | Fluxo do usuário inalterado. |
| AUD-04 Acessibilidade/performance | PASSA | Nenhum elemento ou budget alterado; gates mantidos. |
| AUD-05 Front-end/console | PASSA | Nenhum código de front-end alterado; console-zero existente mantido. |
| AUD-06 Back-end/dados/segurança | PASSA | Cobertura CodeQL completada para TS/JS e Rust e CI reativado, sem supressão. |
| AUD-07 Full stack | PASSA | CI completo no HEAD resultante exercita testes nos 3 SOs, build Tauri e SAST das duas linguagens. |
| AUD-08 Arsenal aplicado | PASSA | Regras incorporadas: toda linguagem com código entra na matriz CodeQL com categoria própria; workflow desativado é falha a corrigir, nunca estado aceito. |
| AUD-09 Cético | PASSA | Diff conferido arquivo a arquivo; alertas e estado do workflow relidos ao vivo; nenhum gate enfraquecido. |

Adendo Frente F (mesma passada): a primeira análise JavaScript/TypeScript após reativar o CI abriu o alerta novo #88 (`js/file-system-race`, `scripts/format-check.mjs`: `statSync` antes de `readFileSync`, TOCTOU). Corrigido sem supressão: travessia por `Dirent` do `readdirSync`, symlink não seguido e leitura pelo descritor (`openSync` + `readFileSync(fd)`), com `node scripts/format-check.mjs` verde local (56 arquivos). AUD-06/AUD-09 PASSA nesta ocorrência; fechamento do #88 confirmado pelo CI e pela API na mesma passada.
