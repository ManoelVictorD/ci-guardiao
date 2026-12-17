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
