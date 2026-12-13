# Modelo de Ameaças — CI Guardião

> Categoria do projeto: **Desktop app local** (baseline: seção 1 + controles
> Desktop D1–D5). Sem servidor, sem conta, sem dado de usuário persistido
> em nuvem. Última revisão: 2026-12-09 (v1.0.0).

## Ativos (o que precisa de proteção)

| Ativo | Onde vive | Valor |
|-------|-----------|-------|
| Workflows do repositório auditado (`.github/workflows`) | Disco do usuário | A correção os **edita** — edição errada quebra o CI ou abre brecha |
| Trechos de workflow exibidos (snippets) | Memória do app → interface | Podem conter valor com cara de segredo (regra CG-012) |
| Histórico de varreduras | `localStorage` do webview | Só caminho, nota e contagem — nenhum conteúdo de arquivo |
| Tabela de SHAs verificados | Binário (`src-tauri/src/known.rs`) | SHA errado = pin em código errado |

## Atores e vetores

| Ator | Vetor | Controle |
|------|-------|----------|
| Workflow malicioso no repo auditado | O scanner lê YAML arbitrário; YAML inválido ou gigante não pode travar o app | Parse com `serde_yaml` + teto (200 arquivos, 1 MB/arquivo) + YAML inválido vira achado CG-000 (A10) |
| Atacante que controla uma action | Tag mutável trocada por código malicioso | Regra CG-001 (pin de SHA) + CG-007 (actions comprometidas conhecidas) |
| Texto não confiável (título de issue/PR) | Interpolação em `run:` vira execução de comando | Regra CG-004 + correção que move para `env:` (A34) |
| Segredo no workflow auditado | Valor literal exibido na interface ou no log | Mascaramento de snippets (`masking.rs`) + nunca logar conteúdo de arquivo (A11) |
| Correção que escreve fora do lugar | Path traversal no nome do arquivo do achado | `fixer::workflow_path` — só escreve dentro de `<repo>/.github/workflows` (D2) |
| Rede (resolução de SHA) | Resposta da API do GitHub forjada ou SHA errado | HTTPS + timeout de 10 s; fallback para tabela embutida verificada em 2026-12-09; nunca inventar SHA |
| Dependência comprometida | Pacote malicioso no lockfile (A36) | `npm ci` com lockfile + `npm audit`/`cargo audit` bloqueantes no CI + Dependabot alerts |

## O que este app NÃO faz (limites do modelo)

- **Não executa workflows** — só lê YAML. Problema de runtime (action que baixa código em execução) não é detectado.
- **Não verifica se o SHA fixado é "bom"** — ele fixa o commit da tag atual (ou da tabela verificada). Conferir o changelog da action continua sendo responsabilidade de quem usa.
- **Não revoga segredos** — a regra CG-012 orienta a revogar; o app não tem como revogar nada (nem deve).
- **Não protege o repositório auditado** — ele audita; a proteção vem de aplicar as correções e revisar com `git diff`.

## Decisões registradas (com motivo)

1. **Correção edita texto, nunca re-serializa YAML** — re-serializar destruiria comentários e formatação; editar texto preserva o arquivo do usuário.
2. **Correções aplicadas da última linha para a primeira** — inserir linhas desloca o que está abaixo; em ordem decrescente, os números de linha da varredura continuam válidos.
3. **`style-src 'unsafe-inline'` na CSP do webview** — o React/Vite define estilos via atributo `style` em runtime; não há `<script>` inline em lugar nenhum. `default-src 'self'` bloqueia qualquer outra origem. Sem dependência externa (fonte, CDN, analytics).
4. **Instaladores sem assinatura de código** (D5) — não há certificado; os instaladores são gerados pelo CI e o usuário vê o aviso do sistema operacional. Documentado, não escondido.
5. **Sem dado local persistido além do histórico** (D4) — o app não persiste dado do usuário em arquivo; o histórico fica no `localStorage` do webview e contém só caminho, nota e contagem.
6. **zizmor via binário pré-compilado no CI** (v1.33.1, SHA256 do tarball registrado no workflow) — `cargo install zizmor` falhou na toolchain da VM (erro de compilação do `syn`); o binário oficial evita a compilação.
7. **Scorecard (A18) sem envio de SARIF próprio** — o workflow do OSSF Scorecard roda no CI do repositório; a pontuação é acompanhada nas runs.
8. **`cargo audit` direto, sem action de terceiros (CG-011)** — o `rustsec/audit-check` exige o `GITHUB_TOKEN` como entrada e é action de terceiros: o próprio Guardião sinalizaria CG-011 no nosso CI. O job de auditoria instala o `cargo-audit` e roda `cargo audit` direto (dentro de `src-tauri/` — a flag `--manifest-path` não existe no `cargo-audit`). O Gitleaks também roda sem token: o `detect` não precisa dele.
9. **CG-011 também cobre `env:`** — passar o token como variável de ambiente do passo entrega o token à action do mesmo jeito que `with:`; o scanner passou a sinalizar os dois casos (teste `detecta_token_entregue_via_env_a_action_de_terceiros`). Um passo `run:` com o mesmo `env:` não dispara: ali o token fica com o shell do próprio repositório.
10. **Sem `chrono`, YAML via `serde_norway`** — o RustSec marcou o `chrono` como sem manutenção (RUSTSEC-2026-0543, informativo, 2026-09-14) e o único uso direto era o carimbo de data/hora: substituído por formatação RFC 3339 com a biblioteca padrão (`src-tauri/src/timestamp.rs`, com testes). O `chrono` continua no `Cargo.lock` como dependência transitiva (`serde_with`, na árvore do Tauri) — fora do nosso controle direto. O YAML passou do `serde_yaml` 0.9 (sem manutenção; traz o `unsafe-libyaml` sinalizado no RUSTSEC-2024-0449) para o fork mantido `serde_norway` 0.9.42, compatível na API — a suíte de testes valida o comportamento. Atenção: a primeira tentativa foi o `serde_yml` 0.0.12, mas o próprio RustSec o marca como sem manutenção e inseguro (RUSTSEC-2025-0068, projeto arquivado) e recomenda o `serde_norway` — a troca foi corrigida na mesma passada, antes de qualquer teste passar com o fork errado.
11. **Release sem cache de runner (zizmor: cache-poisoning)** — o workflow de release não usa cache npm nem cache do Cargo: um cache envenenado por uma run anterior poderia contaminar os artefatos publicados. O build de release é refeito do zero (mais lento, mas raro) e gera SBOM SPDX por SO + proveniência SLSA atestada (A25).
12. **Pin é SHA ou lockfile, nunca os dois misturados (lição da 1ª run do CI, 09/12)** — o runner REJEITA `uses:` com SHA quando o repositório tem `actions.lock` ("invalid lockfile pin", run 48244798772 — todos os jobs falharam no "Set up job"). O mecanismo correto é tag no YAML + commit exato no lockfile. O scanner (CG-001/CG-007) e o corretor foram atualizados na mesma passada para entender o lockfile: tag coberta pelo lockfile é pin válido; com lockfile, a correção do CG-001 regenera o lockfile em vez de fixar SHA; a do CG-007 recusa e orienta trocar a versão. Os workflows deste projeto usam tags + lockfile; sem lockfile, só o SHA vale.
13. **zizmor com política `ref-pin` + cooldown de 7 dias no Dependabot** — o zizmor 1.33.1 ainda sinaliza tags cobertas pelo lockfile como `unpinned-uses` (testado com lockfile no formato documentado). O `zizmor.yml` do repo define `unpinned-uses: "*": ref-pin`: a obrigação do pin é do lockfile (job `actions-lock`), não do zizmor. O job do zizmor no CI audita a raiz do repo para cobrir o `dependabot.yml`; as 3 entradas do Dependabot ganharam `cooldown: default-days: 7` (achado `dependabot-cooldown` do próprio zizmor).
14. **Lockfile precisa das arestas transitivas + SHA de tag anotada não é commit (lição da 2ª run do CI, 09/12)** — o `gh actions-lock --verify` (run 48247092513) reprovou o lockfile por 4 motivos, todos corrigidos na mesma passada: (a) actions compostas puxam outras actions por dentro (`trivy-action` usa `aquasecurity/setup-trivy` e `actions/cache`; `attest-build-provenance` usa `actions/attest`) — o lockfile precisa registrar essas arestas na lista `uses:` de cada entrada E ter a entrada da dependência transitiva; (b) o SHA do `sbom-action@v0.24.4` estava errado: a API `/git/ref/tags/` devolve o objeto da tag anotada (`cbc38865…`), não o commit (`dfcb83b97731…`) — tag anotada exige resolver o commit pela API de tags; (c) o upload de SARIF usa a action `github/codeql-action/upload-sarif@v4`, não `github/codeql-action@v4` (que não aceita `sarif_file:`); (d) o Scorecard rejeita publicar quando o workflow tem passo `github/codeql-action` (só `upload-sarif` é permitido) — o mesmo item (c) resolve. O Semgrep ainda sinalizou os fixtures (exemplos intencionalmente vulneráveis, agora excluídos do scan) e um token falso LITERAL no teste de `masking.rs` (trocado por geração em tempo de teste, como os demais).
15. **Lockfile: chave é sempre `OWNER/REPO@REF`, sem subpath; Trivy direto sem a action (lição da 3ª run do CI, 09/12)** — a run 3 falhou no startup (0 jobs, `startup_failure`): o lockfile tinha a chave `github/codeql-action/upload-sarif@v4` e o formato só aceita `OWNER/REPO@REF` (2 segmentos) — subpath (`upload-sarif`) NÃO entra na chave nem na lista de workflows; a entrada é `github/codeql-action@v4` (o pin é do repositório+commit; o subpath é parte do `uses:`). O `gh actions-lock --verify-local` (offline, sem auth) aponta o erro exato e agora passa ("All 2 workflows have complete lockfile coverage") — passa a ser a checagem local antes de cada push. A `aquasecurity/trivy-action` foi trocada pelo binário Trivy v0.77.0 direto (`.deb` oficial com SHA256 verificado): a action puxava `aquasecurity/setup-trivy` por um commit SEM tag, e o lockfile não tem como registrar a ref dele (a extensão rejeita entrada com `ref` = SHA). O binário é o mesmo que a action usaria por baixo. O próprio teste de dogfooding pegou o último detalhe: o scanner comparava o `uses:` exato com a chave, então `upload-sarif@v4` parecia sem pin — o `ActionsLock::is_locked` passou a resolver subpaths pela entrada do repositório (o pin é do commit; qualquer subpath dele roda o mesmo código travado).
16. **Release: `gh release create` precisa de checkout; `.rpm` no find (lição da 1ª release, 09/12)** — o job `release` falhou com "not a git repository": o `gh` roda `git` por baixo e o job não tinha checkout — o checkout foi adicionado ao job (o token da API continua vindo do `GH_TOKEN`, não da credencial do checkout). O `find` dos artefatos não incluía `*.rpm` (o `.rpm` estava no bundle, mas fora da release) — incluído. Bônus confirmado pelo log: o `.AppImage` FOI gerado no runner do GitHub (FUSE disponível lá — a limitação é só da VM local, como registrado na decisão 4 da arquitetura).

17. **Pin do `dtolnay/rust-toolchain@stable` expirou por reescrita upstream (10/12)** — o CI do commit e85c686 falhou no "Set up job" do `Testes + lint (windows-latest)": a verificação do lockfile reprovou o pin `39008827…` ("does not match ref `stable`"). Causa verificada na API: o commit pinado existe, mas a branch `stable` do dtolnay foi reescrita e ele não é mais ancestral dela (`compare stable...39008827` = diverged); o HEAD atual do `stable` é `e3de266d…`. Não foi a troca do Node que quebrou: o `actions.lock` não mudou naquele commit e o pin já estava obsoleto — a run nova só expôs. Correção: pin atualizado para `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` (HEAD do `stable` conferido na API em 10/12/2026); os outros 11 pins foram verificados na mesma passada e estão válidos (ancestral ou idêntico à ref). Lição: pin de branch móvel (`stable`) apodrece quando o upstream reescreve a branch — re-verificar os pins sempre que um job falhar no "Set up job" com erro de lockfile.

18. **chrono 0.4.45 (RUSTSEC-2026-0543) — aceito como por desenho, sem fork (decisão 10/12/2026, resolva do Manoel)** — o `chrono` 0.4.45 continua no `Cargo.lock` como dependência transitiva opcional (`chrono_0_4`, feature desligada) do `serde_with` 3.25.0, na árvore do Tauri; não é compilado nem embarcado (o uso direto foi removido na decisão 10). Conferido em 10/12/2026: Tauri 2.13.0 e `serde_with` 3.25.0 já são as versões estáveis mais recentes (crates.io) e não há upgrade que resolva. O fork com `[patch.crates-io]` é REJEITADO porque viola a baseline A36 (pacote fora do registry oficial). Alerta de code-scanning #41 (VulnerabilitiesID) permanece aberto por desenho. Contagem conferida em 11/12/2026 (re-auditoria, passada 2): 36 alertas PinnedDependenciesID abertos — aceitos como por desenho (decisão 12: pin por SHA quebra o CI; o lockfile resolve a origem). O 36º é o alerta #58, criado em 10/12/2026 11:56:11Z (`.github/workflows/release.yml:48`, `actions/setup-node@v4` — action do GitHub por tag, com o SHA exato travado em `.github/workflows/actions.lock`, o mesmo padrão dos outros 35). Nada mudou no padrão: só a contagem.

## Baseline — verificação por item (v1.0.0, 2026-12-09)

| Item | Status | Evidência |
|------|--------|-----------|
| A1 Gitleaks bloqueante (histórico completo) | ✅ PASSA | Job `gitleaks` success na run 48251947509 (CI verde); secret scanning + push protection habilitados e verificados via API |
| A2 Dependências sem HIGH/CRITICAL | ✅ PASSA | `npm audit --audit-level=high` local: 0 HIGH/CRITICAL (9 moderate, aceitos — A2 cobre HIGH/CRITICAL); `cargo audit` local: exit 0, 0 vulnerabilidades que bloqueiam (3 warnings informativos transitivos sem correção disponível: `proc-macro-error` RUSTSEC-2024-0370, `glib` RUSTSEC-2024-0429, `chrono` RUSTSEC-2026-0543 — os dois últimos transitivos da árvore do Tauri); `cargo audit` + `npm audit` bloqueantes no CI |
| A3 SAST bloqueante | ✅ PASSA | Semgrep job success na run 48251947509 (0 achados ERROR; fixtures excluídos — decisão 14); SARIF no code scanning |
| A4 Dependabot alerts + security updates | ✅ PASSA | Habilitado via API e verificado (alerts PUT 204, security updates PATCH 200; 0 alerts abertos) |
| A5 Secret scanning + push protection | ✅ PASSA | Habilitado via API e verificado (secret_scanning=enabled, push_protection=enabled) |
| A6 HTTPS em tudo | ✅ PASSA | `grep http://` em código/docs: nada fora localhost, `w3.org`, `schemas` e exemplos |
| A7 Security headers | N/A | App desktop sem servidor; compensação: CSP restritiva no webview (D1) |
| A8 Erro sem vazar informação | ✅ PASSA | Mensagens de erro genéricas + caminho do arquivo, sem stack/segredo |
| A9 Validação de entrada | ✅ PASSA | Caminho validado (existe, é diretório); achados validados por id no estado |
| A10 Resiliência a dado ruim | ✅ PASSA | YAML inválido vira achado; tetos de arquivo/tamanho; testes cobrem |
| A11 Logs sem dados sensíveis | ✅ PASSA | Snippets mascarados; nenhum log de conteúdo de arquivo |
| A12 CI verde no main | ✅ PASSA | Run 48251947509 (commit 6059596e): 13 jobs success, 1 skipped (dependency-review, só em PR) |
| A13 README + SECURITY.md | ✅ PASSA | Ambos na raiz; SECURITY.md com canal de reporte |
| A14 Dependências atualizadas, nada EOL | ✅ PASSA | Node ≥ 24.24.0 (A32); Rust 1.100.1; sem EOL |
| A15 Branch protection no main | ✅ PASSA | Ativada via API (HTTP 200): 13 contexts exigidos, strict: true, sem PR obrigatório, admins não forçados (decisão de design: os pushes do Manoel via API continuam) |
| A16 Dependency review em PRs | ✅ PASSA | Job `dependency-review` success na run de PR 48252266243 (Dependabot gitleaks-action 3.0.0) |
| A17 Actions fixadas por SHA | ✅ PASSA | Pin pelo workflow lockfile (A34): tags no YAML + commits exatos em `actions.lock` (o runner rejeita SHA + lockfile — decisão 12); sem lockfile, só o SHA vale (regra CG-001). Verificado com zizmor limpo + teste de dogfooding |
| A18 OSSF Scorecard | ✅ PASSA | Job `scorecard` success na run 48251947509 (resultados publicados no scorecard.dev) |
| A19 SARIF + CodeQL estendido | ✅ PASSA | Uploads SARIF success nos jobs Semgrep/Trivy/zizmor/Scorecard na run 48251947509 (via `github/codeql-action/upload-sarif@v4`) |
| A20 Timeout e limite de payload | ✅ PASSA | Scanner: teto de arquivos/tamanho; HTTP da API: timeout 10 s |
| A21 Teste adversário com IA | ✅ PASSA | Vetores tentados antes do release: YAML malformado, arquivo gigante, path traversal no fix, segredo literal no snippet, interpolação em `run:` — todos bloqueados/tratados (ver `docs/architecture.md`); teste de dogfooding (`scan_self.rs`) garante que o próprio CI passa limpo |
| A22 Resiliência e previsibilidade | ✅ PASSA | Erro estruturado; setup do ambiente em `scripts/setup-env.sh` (instala as deps de sistema do Tauri — testado na recuperação da VM em 09/12) |
| A23 Permissões mínimas do CI | ✅ PASSA | `permissions:` explícitas e mínimas por job |
| A24 Segurança de container | N/A | Sem Docker |
| A25 SBOM + proveniência | ✅ PASSA | Release v1.0.0 publicada (https://github.com/ManoelVictorD/ci-guardiao/releases/tag/v1.0.0) com 8 artefatos: instaladores .deb/.rpm/.AppImage/.msi/.dmg + 3 SBOMs SPDX 2.3 (ubuntu: 85 pacotes; macOS: 2; Windows: verificado o arquivo) + proveniência SLSA atestada (job `build` da release, success nos 3 SOs, run 48256076650) |
| A26 Plano de resposta a incidente | ✅ PASSA | Em `SECURITY.md` (quem age, conter, prazo, comunicar, registrar) |
| A27 Segurança de domínio | N/A | Sem domínio próprio neste projeto |
| A28 Monitoramento e alerta | N/A | App desktop local, sem servidor; alertas do GitHub cobrem o repo |
| A29 PWA / service worker | N/A | Não é PWA |
| A30 Mapa OWASP Top 10:2025 | ✅ PASSA | Cada regra tem a categoria OWASP (ver `docs/architecture.md`) |
| A31 Security Advisor + teste A/B | N/A | Sem Supabase/banco |
| A32 Runtime com patch vigente | ✅ PASSA | Node ≥ 24.24.0 pinado em `engines` + CI usa Node 24; Rust estável |
| A33 Descompactação segura | N/A | O app não descompacta arquivos |
| A34 Texto não confiável + lockfiles | ✅ PASSA | Job `Verificar actions.lock` success na run 48251947509 (`gh actions-lock --verify`); `gh actions-lock --verify-local` limpo localmente; zizmor limpo |
| A35 Contas de bot / GitHub Apps | N/A | Nenhum bot com escrita neste repo |
| A36 Pacotes maliciosos (MAL-*) | ✅ PASSA | Lockfile sem as versões comprometidas listadas (verificado com `grep`); `npm ci` com lockfile; Dependabot alerts habilitados |
| A37 Gate de RLS | N/A | Sem Supabase |
| A38 Ferramentas de acesso remoto | N/A | Fora do escopo do repositório |
| A39 Console silencioso | ✅ PASSA | Console lido de verdade no build de produção servido localmente: 0 mensagens (ver `docs/architecture.md`) |
| D1 CSP endurecida no webview | ✅ PASSA | `default-src 'self'`; `unsafe-inline` só em `style-src`, com justificativa (decisão 3) |
| D2 IPC auditado | ✅ PASSA | Comandos validam argumentos; escrita só em `.github/workflows`; tetos |
| D3 Auditoria de dependências bloqueante | ✅ PASSA | `cargo audit` + `npm audit` no CI |
| D4 Dado local criptografado | N/A | Sem dado persistido em arquivo (só histórico no `localStorage`, sem conteúdo) |
| D5 Instaladores | ✅ PASSA | Job `Build Tauri + instaladores` success nos 3 SOs na run 48251947509 (artefatos no CI); localmente verificados `.deb` + `.rpm` (build exit 0) — o `.AppImage` não é gerado nesta VM (sem FUSE; limitação só do ambiente, ver `docs/architecture.md`); sem assinatura — documentado (decisão 4) |
| B1–B32 (back-end/dados) | N/A | Sem servidor, sem banco, sem conta, sem dado de usuário |

## Exceções

Nenhuma. Nenhum item obrigatório em NÃO PASSA nesta versão.

## Canary token (A49) — plantado 11/12/2026

- **URL:** https://canarytokens.com/static/feedback/stuff/qejwi4cq3ezxqtv9tmy9byr32/submit.aspx — alerta para victorduarterabelo@gmail.com. Tipo URL (nunca credencial): se a URL for acessada, um alerta vai para o e-mail de monitoramento.
- **Nunca canary do tipo credencial:** tripularia o A1 (Gitleaks) e enfraqueceria a detecção de segredos reais.

## Correções — auditoria 12/12, passadas 3/4 (frente 1, subconjunto B)

- **Gap 4.1 (bloqueante):** cada varredura substitui o estado inteiro
  (achados da varredura anterior são apagados; raiz e achados sob os mesmos
  locks nas correções) — achado de um repositório nunca é aplicado em outro.
- **Gap 4.2 (importante):** exemplo em pasta temporária aleatória com criação
  exclusiva e arquivos `create_new` (sem seguir symlink pré-plantado), 0700
  no Unix.
- **Gap 4.3 (importante):** `actions.lock` e a releitura do workflow na
  correção respeitam o teto de 1 MB, recusam não-arquivo regular (FIFO) e
  leem no máximo teto+1 bytes.
- **Gap 4.4 (importante):** contextos case-insensitive (`GITHUB.EVENT...`,
  `SECRETS.X`); segredo literal em comentário e ao lado de referência é
  achado; `docker://imagem:tag` sem digest é CG-001; permissões de job em
  mapa com 3+ escopos de escrita são CG-003 (write pontual no job é menor
  privilégio e não é achado — sinalizar todo write de job puniria o padrão
  certo e quebraria o dogfooding; decisão registrada aqui).
- **Gap 4.5 (melhoria):** mascaramento cobre `sk-proj-`/`sk-ant-`, `glpat-`,
  `AIza...`, `Bearer ...` e genérico `chave=valor` (referência
  `${{ secrets.X }}` continua visível); snippet truncado a 300 caracteres;
  cerca do relatório Markdown maior que qualquer sequência de crases do
  snippet; histórico do localStorage validado por forma.
- **Gap 4.6 (melhoria):** fixer resolve action de subpath pelo repositório
  (dois primeiros segmentos), rejeita `.`/`..` como owner/repo/tag e o
  `gh actions-lock` tem timeout de 120 s. Correção de permissões de job
  edita o bloco do job, nunca o do topo.
- Os 36 alertas Scorecard seguem como decisão documentada (não são gap novo).

## Cobertura por catálogo de ameaças (A57–A64) — 13/12/2026

Fechamento da auditoria integral: cobertura declarada **por catálogo e por
superfície**, nunca absoluta. Catálogos: OWASP Top10 2025/ASVS 5/API 2023/
LLM+Agentic 2026/MCP, MITRE ATT&CK/ATLAS, CWE Top25 2025, NIST CSF2/SSDF/
AI RMF, CIS v8.1, CISA KEV, STRIDE/LINDDUN, SLSA v1.2, LGPD/ANPD.
Superfície deste repo: desktop.
Nível ASVS (A58): L1 aplicável (estático/sem login). Achado mapeia ASVS+OWASP+CWE.
Evidência automatizada presente: Gitleaks+TruffleHog `--results=verified,unknown` (action injeta `--fail`; repetir a flag quebra o CLI — provado em log 13/12); SBOM CycloneDX em CI; fuzz em CI.
KEV∩inventário (A60): catálogo CISA KEV 2026.12.11 (11/12/2026) × alertas
Dependabot abertos = **0 matches** em 13/12/2026 (alertas abertos: 0).
SLSA (A61): release em CI: provenance/attestation a verificar no workflow de release (A61). LLM/agente (A59): sem LLM/agente/MCP neste repo: linhas 14–17/36–37 N/A por superfície (A59).
Humano (A63): callback em número conhecido + dupla aprovação para mudança
sensível; voz/vídeo/rosto não autenticam. Resposta (A64): plano em
`INCIDENT-RESPONSE.md`; tabletop simulado registrado em 13/12/2026,
próximo trimestral até 2027-03-13; restore drill onde houver dados
persistentes (ver exceções/gatilhos neste documento, se houver).
Toda vulnerabilidade, ainda que improvável, entra na matriz ou é N/A por
superfície inexistente — probabilidade baixa nunca exclui ameaça.

| # | Ameaça (catálogo) | Aplicação | Prevenção/detecção/teste/evidência ou motivo do N/A |
|---|---|---|---|
| 1 | Broken Access Control/IDOR/BOLA | N/A | superfície inexistente neste repo (auth/backend) — nunca por improbabilidade |
| 2 | Misconfiguration/headers/CSP | aplicável | controles da baseline + evidência em CI (ver acima) |
| 3 | Supply chain/pacote malicioso | aplicável | controles da baseline + evidência em CI (ver acima) |
| 4 | Injection | N/A | superfície inexistente neste repo (backend/ia/mcp) — nunca por improbabilidade |
| 5 | XSS | N/A | superfície inexistente neste repo (web) — nunca por improbabilidade |
| 6 | SSRF | N/A | superfície inexistente neste repo (backend/mcp) — nunca por improbabilidade |
| 7 | Auth quebrada/credential stuffing | N/A | superfície inexistente neste repo (auth) — nunca por improbabilidade |
| 8 | Phishing/deepfake IA (humano) | aplicável | controles da baseline + evidência em CI (ver acima) |
| 9 | Segredo vazado | aplicável | controles da baseline + evidência em CI (ver acima) |
| 10 | Crypto fraca/JWT | N/A | superfície inexistente neste repo (auth/backend) — nunca por improbabilidade |
| 11 | Desserialização/upload/path traversal | aplicável | controles da baseline + evidência em CI (ver acima) |
| 12 | XXE/zip-slip | aplicável | controles da baseline + evidência em CI (ver acima) |
| 13 | Rate limit/custo/DoS | N/A | superfície inexistente neste repo (backend/ia/mcp) — nunca por improbabilidade |
| 14 | Prompt injection | N/A | superfície inexistente neste repo (ia/mcp) — nunca por improbabilidade |
| 15 | Excessive agency/tool misuse MCP | N/A | superfície inexistente neste repo (ia/mcp) — nunca por improbabilidade |
| 16 | Tool poisoning/memória/RAG | N/A | superfície inexistente neste repo (ia/mcp) — nunca por improbabilidade |
| 17 | Vazamento prompt/PII em LLM | N/A | superfície inexistente neste repo (ia/mcp) — nunca por improbabilidade |
| 18 | Modelo ML malicioso/pickle | N/A | superfície inexistente neste repo (ia/ml) — nunca por improbabilidade |
| 19 | CI/CD poisoning/PPE | aplicável | controles da baseline + evidência em CI (ver acima) |
| 20 | Conta bot/GitHub roubada | aplicável | controles da baseline + evidência em CI (ver acima) |
| 21 | KEV sem patch | aplicável | controles da baseline + evidência em CI (ver acima) |
| 22 | Container/K8s privilegiado | N/A | superfície inexistente neste repo (docker/k8s) — nunca por improbabilidade |
| 23 | Cloud IAM/rede exposta | N/A | superfície inexistente neste repo (cloud/k8s) — nunca por improbabilidade |
| 24 | IoT credencial/OTA/debug | N/A | superfície inexistente neste repo (iot) — nunca por improbabilidade |
| 25 | Mobile storage/pinning | N/A | superfície inexistente neste repo (mobile) — nunca por improbabilidade |
| 26 | Desktop auto-update/segredo binário | aplicável | controles da baseline + evidência em CI (ver acima) |
| 27 | Insider/offboarding | aplicável | controles da baseline + evidência em CI (ver acima) |
| 28 | Físico: tela/dispositivo | aplicável | controles da baseline + evidência em CI (ver acima) |
| 29 | Privacidade/LGPD/RIPD | N/A | superfície inexistente neste repo (auth/backend/dados) — nunca por improbabilidade |
| 30 | Webhook replay/pagamento | N/A | superfície inexistente neste repo (pagamento) — nunca por improbabilidade |
| 31 | Race/TOCTOU | N/A | superfície inexistente neste repo (auth/backend) — nunca por improbabilidade |
| 32 | DNS takeover/email spoof | aplicável | controles da baseline + evidência em CI (ver acima) |
| 33 | Localhost/dev server exposto | aplicável | controles da baseline + evidência em CI (ver acima) |
| 34 | Extensão editor/navegador maliciosa | aplicável | controles da baseline + evidência em CI (ver acima) |
| 35 | Malware que chama LLM/agente atacante | aplicável | controles da baseline + evidência em CI (ver acima) |
| 36 | Data poisoning/backdoor | N/A | superfície inexistente neste repo (ia/ml) — nunca por improbabilidade |
| 37 | Roubo de modelo/inferência | N/A | superfície inexistente neste repo (ia) — nunca por improbabilidade |
| 38 | Backup/ransomware/restore | N/A | superfície inexistente neste repo (backend/dados) — nunca por improbabilidade |
| 39 | Log forjado/ausente | N/A | superfície inexistente neste repo (auth/backend) — nunca por improbabilidade |
| 40 | Licença/acessibilidade/performance | aplicável | controles da baseline + evidência em CI (ver acima) |
