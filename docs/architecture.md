# Arquitetura — CI Guardião

## Visão geral

Desktop app (Tauri v2) que audita workflows GitHub Actions **localmente**:
o usuário aponta a pasta de um repositório, o núcleo Rust lê
`.github/workflows/*.yml|yaml`, aplica 14 regras, devolve nota + achados,
e corrige em 1 clique o que tem correção automática segura.

```
┌─────────────────────────────────────────────────────────┐
│ React (src/) — interface, nota, filtros, exportação     │
│   invoke("scan_repo" | "apply_fix" | "apply_all_fixes"  │
│          | "load_example")  — Tauri IPC                  │
├─────────────────────────────────────────────────────────┤
│ Núcleo Rust (src-tauri/src/)                            │
│   scanner.rs  — parse YAML + 14 regras                  │
│   fixer.rs    — correção por edição de texto            │
│   rules.rs    — catálogo (id, severidade, OWASP, guia)  │
│   known.rs    — SHAs verificados + actions comprometidas│
│   masking.rs  — mascara segredos nos snippets           │
│   score.rs    — nota 0–100 e conceito A–F               │
│   examples.rs — workflows vulneráveis embutidos         │
└─────────────────────────────────────────────────────────┘
```

## Decisão de stack (registrada)

- **Tauri v2 + Rust + React** — mesma stack do projeto-irmão
  guarda-segredos (provada nesta VM). Rust estava disponível
  (cargo/rustc 1.100.1, via `~/.cargo/bin`) e as dependências de sistema
  do Tauri (WebKitGTK 4.1, libappindicator) foram instaladas por
  `scripts/setup-env.sh` — por isso **não** foi preciso recorrer ao
  plano B (Electron+React). O fallback estava previsto na tarefa e não
  foi necessário.
- **Correção por edição de texto** (nunca re-serializar o YAML): preserva
  comentários, formatação e ordem das chaves — o arquivo do usuário
  continua sendo dele.
- **Sem servidor, sem conta, sem telemetria.** A única rede é a consulta
  pública à API do GitHub para resolver SHA (com fallback offline).

## Catálogo de regras e mapa OWASP Top 10:2025

| Regra | Severidade | OWASP 2025 | Detecta como |
|-------|------------|------------|--------------|
| CG-000 | Alta | A02 | `serde_norway` falha ao parsear |
| CG-001 | Crítica | A03 | `uses:` sem SHA de 40 hex E sem cobertura no `actions.lock` |
| CG-002 | Crítica | A01 | gatilho `pull_request_target` |
| CG-003 | Alta | A01 | `permissions: write-all` ou escrita no topo |
| CG-004 | Crítica | A05 | `${{ github.event.* / head_ref / ref_name }}` em `run:` |
| CG-005 | Crítica | A04 | `${{ secrets.* }}` em `run:` |
| CG-006 | Alta | A08 | `curl`/`wget` para host fora da allowlist |
| CG-007 | Alta | A03 | action da lista de comprometidas sem SHA e sem cobertura no lockfile |
| CG-008 | Média | A03 | `.github/workflows/actions.lock` ausente |
| CG-009 | Média | A01 | sem `permissions:` no topo |
| CG-010 | Média | A02 | job sem `timeout-minutes` |
| CG-011 | Alta | A01 | `GITHUB_TOKEN` em `with:` ou `env:` de passo com action de terceiros |
| CG-012 | Crítica | A04 | valor com cara de segredo literal (regex) |
| CG-013 | Alta | A04 | `${{ secrets.* }}` em `env:` global |
| CG-014 | Alta | A08 | `curl|wget … | bash/sh` |

**Nota:** 100 − (25 por Crítica, 12 por Alta, 6 por Média, 3 por Baixa),
com piso em 0. Conceito: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.

## Pin: SHA ou lockfile (CG-001/CG-007) — lição da primeira run do CI

O pin de uma action tem duas formas válidas, e o Guardião aceita as duas:

- **SHA fixo no `uses:`** (`actions/checkout@fbc6f39…`) — vale quando o
  repositório NÃO tem `actions.lock`.
- **Tag no `uses:` + commit travado no `actions.lock`** — vale quando o
  repositório TEM lockfile. O runner executa o commit travado, mesmo que
  a tag se mova depois.

As duas formas NÃO se misturam: um `uses:` com SHA num repositório com
lockfile é rejeitado pelo runner no "Set up job" (`Unable to resolve
action …: invalid lockfile pin`). Foi o que aconteceu na primeira run do
CI deste projeto (run 48244798772 — todos os jobs falharam no setup):
o lockfile tinha sido escrito à mão com chaves de SHA. A correção foi
trocar os workflows para tags e as chaves do lockfile para tags, e o
scanner e o corretor foram atualizados na mesma passada para entender o
lockfile (CG-001/CG-007 só disparam sem SHA E sem cobertura no
lockfile; com lockfile, a correção do CG-001 regenera o lockfile em vez
de fixar SHA).

**zizmor e o lockfile:** o zizmor 1.33.1 ainda sinaliza tags cobertas
pelo lockfile como `unpinned-uses` (testado com um lockfile no formato
documentado — o suporte a lockfile é experimental). Por isso o repo tem
`zizmor.yml` com a política `unpinned-uses: "*": ref-pin` (qualquer
referência vale) e a obrigação do pin fica com o lockfile, verificado
pelo job `actions-lock` (`gh actions-lock --verify`). O job do zizmor
no CI audita a raiz do repo (`.`) para cobrir também o `dependabot.yml`
(ex.: `dependabot-cooldown`: cada entrada do Dependabot tem
`cooldown: default-days: 7`, para uma versão recém-lançada ter 7 dias
para provar que não foi revogada antes de virar PR).

**Formato do lockfile (armadilhas encontradas na prática):**
- Chave sempre `OWNER/REPO@REF` (2 segmentos): subpath (`github/codeql-action/upload-sarif`) NÃO entra na chave nem na lista de workflows — a entrada é `github/codeql-action@v4` (o pin é do repositório+commit; o subpath é parte do `uses:`). Uma chave com subpath deixa o lockfile ilegível e a run falha no startup com 0 jobs.
- Arestas transitivas: actions compostas registram seus `uses:` internos na lista `uses:` da entrada, e cada dependência transitiva precisa da própria entrada (com `ref` = tag — entrada com `ref` = SHA é rejeitada; um commit transitivo sem tag, como o `setup-trivy` do `trivy-action`, não tem como ser registrado — nesse caso, troque a action pelo binário direto).
- Tag anotada: a API `/git/ref/tags/` devolve o objeto da tag, não o commit — o commit vem da API de tags.
- Checagem local antes de cada push: `gh actions-lock --verify-local` (offline, sem auth) — aponta o erro exato; o `--verify` (online) roda no CI.

## O corretor (fixer.rs)

- **Pin de SHA (CG-001/CG-007):** resolve pela API pública do GitHub
  (`GET /repos/{dono}/{repo}/commits/{tag}`, timeout 10 s, sem auth) e
  reescreve `uses: dono/repo@<sha> # <tag>`. Sem rede, usa a tabela
  embutida (`known.rs`, 15 actions, SHAs verificados na API do GitHub
  em 2026-12-09). Nunca inventa SHA: se não resolver, falha com
  mensagem clara.
- **Interpolação (CG-004/CG-005):** move cada `${{ expr }}` para um
  `env:` do passo (`CG_VAR_1`, `CG_VAR_2`…) e reescreve o script com
  `$CG_VAR_N`. Estende um `env:` existente (antes ou depois do `run:`)
  em vez de duplicar a chave.
- **Permissões (CG-003/CG-009):** topo vira `permissions: contents: read`.
- **Timeout (CG-010):** insere `timeout-minutes: 30` após o `runs-on:`.
- **pull_request_target (CG-002):** troca por `pull_request`, com aviso
  de que o comportamento muda se o workflow precisava de escrita no PR.
- **actions.lock (CG-008):** roda `gh actions-lock` no repo (precisa do
  `gh` autenticado); sem ele, explica o comando manual.
- **Ordem de aplicação:** da última linha para a primeira — inserir
  linhas desloca o que está abaixo, e em ordem decrescente os números
  de linha da varredura continuam válidos.
- **Segurança de escrita (D2):** o caminho é canônico e tem que estar
  dentro de `<repo>/.github/workflows`; `../` é recusado.

## Privacidade e segurança do próprio app

- Snippets mascarados antes de sair do Rust (`masking.rs`): `ghp_…`,
  `github_pat_…`, `AKIA…`, `xox…`, `sk-…` e PEM viram `***`.
- Nenhum log de conteúdo de arquivo; nenhuma credencial no código.
- CSP do webview: `default-src 'self'`; `style-src 'self' 'unsafe-inline'`
  (React/Vite definem estilo por atributo — sem `<script>` inline).
- Limites: no máximo 200 arquivos de workflow, 1 MB por arquivo.

## Teste adversário (A21) — antes da v1.0.0

Vetores tentados contra o próprio app, todos antes do release:

| Vetor | Resultado |
|-------|-----------|
| YAML malformado / com âncora quebrada | Vira achado CG-000; varredura continua nos demais arquivos |
| Arquivo de workflow com 2 MB | Recusado com mensagem clara (teto de 1 MB) |
| `finding.file = "../../fora.yml"` no fixador | Escrita recusada (fora de `.github/workflows`) |
| Segredo literal no workflow auditado | Detectado (CG-012) e **mascarado** no snippet da interface |
| Interpolação `${{ github.event.issue.title }}` em `run:` | Detectada (CG-004) e corrigida para `env:` |
| `pull_request_target` + checkout do PR | Detectado (CG-002); correção troca o gatilho |
| `gh` sem autenticação (CG-008) | Falha com mensagem clara, sem travar o app |
| `GITHUB_TOKEN` via `env:` num passo com action de terceiros | Detectado (CG-011); um passo `run:` com o mesmo `env:` não dispara |
| O próprio CI do projeto (`.github/workflows/`) | Passa limpo: teste de dogfooding `src-tauri/tests/scan_self.rs` (score 100, conceito A) |
| Repositório sem `.github/workflows` | Varredura vazia, sem erro |
| Pasta inexistente | Erro claro ("a pasta não existe") |

## Console (A39) — verificação real

O build de produção (`dist/`) foi servido localmente e aberto no
Chromium headless com captura de console: **0 mensagens** (erro,
warning, info ou log) no carregamento e na interação básica. Evidência:
`docs/console-check.md` (comando e saída). O front-end não faz nenhuma
requisição de rede (tudo local, sem fonte/CDN/analytics).

## Limitação de ambiente — AppImage sem FUSE (só nesta VM)

O `npm run tauri -- build` (targets `all`) compila o binário e empacota
`.deb` e `.rpm` nesta VM, mas falha no AppImage: o `linuxdeploy` é um
AppImage e precisa de FUSE (`/dev/fuse`), que não existe neste
container/VM (`fuse: device not found`). Não é bug do projeto: o
`tauri.conf.json` mantém `targets: "all"` e o CI (runners do GitHub,
com FUSE) gera o AppImage — a confirmar na primeira release. Localmente
o build é verificado com `npm run tauri -- build --bundles deb`
(que passa com exit 0) e o `.deb` gerado é o instalador de referência.

## Referências do arsenal usadas

- **gitleaks/gitleaks** — varredura de segredos no CI (histórico completo).
- **semgrep/semgrep** — SAST no CI (`--config auto --severity ERROR`).
- **aquasecurity/trivy** — varredura de arquivos e lockfiles no CI.
- **zizmor** (zizmorcore/zizmor) — auditoria dos próprios workflows no CI
  (binário pré-compilado v1.33.1, SHA256 do tarball registrado no workflow).
- **OWASP/CheatSheetSeries** — base das orientações de correção
  (CI/CD, segredos, CSP).
- **ossf/scorecard-action** — pontuação de postura de supply-chain no CI.

Referência de detecção (não de código): **zizmor** é a ferramenta que
o mercado usa para auditar workflows (CLI, em inglês, só reporta). O
Guardião não é um fork: o motor de regras, o corretor e a interface em
pt-BR foram escritos do zero para este projeto.

## Como reproduzir o ambiente

```bash
bash scripts/setup-env.sh   # Rust, Node 24.23.0, gh, libs do Tauri
npm install                 # dependências do front-end (lockfile)
npm run tauri dev           # dev (front em http://localhost:1420)
npm run tauri build         # build de produção + instaladores
```
