# CI Guardião

**Auditoria local de workflows GitHub Actions, em pt-BR — com correção em 1 clique.**

O workflow de CI é a identidade mais privilegiada e menos vigiada do repositório. O **GhostAction** (onda de 08/10/2026, 346 repositórios, expandindo para 30 mil+) e a variante **wfx-loot** (nov/2026: 4.837 contas comprometidas, segredos roubados de 1.806+ repositórios) usaram workflows maliciosos para roubar segredos e varrer o histórico Git — e ninguém audita workflow à mão.

O CI Guardião aponta a pasta de um repositório, varre `.github/workflows`, lista os achados em português claro (o que está errado, por que é perigoso, como corrigir) e corrige em 1 clique o que tem correção automática segura. **Nada sai da sua máquina.**

## Captura de tela

![Captura de tela da interface do projeto](tests/visual-baselines/desktop.png)

## A dor

- Quem publica repositório no GitHub não quer ver segredo vazado pelo CI — mas revisar YAML à mão é lento, chato e ninguém faz.
- O que existe hoje: **zizmor** (CLI, em inglês, só reporta — não corrige) e revisão manual de YAML. Ou nada.
- Um segredo de CI vazado é acesso à nuvem, ao PyPI e às chaves de IA — o roubo vira outro ataque em cadeia. O custo é o incidente inteiro.

## O que ele faz

- **Varredura local** de todos os workflows (`.github/workflows/*.yml|yaml`): 14 regras (ver `docs/architecture.md`).
- **Nota de segurança 0–100** (conceito A–F) com contagem por severidade.
- **Correção em 1 clique** por achado — ou **"Corrigir tudo"** (da última linha para a primeira, para os números de linha continuarem válidos). Revise com `git diff` antes de commitar.
- **Exemplo vulnerável embutido** — testa o app sem ter um repositório à mão.
- **Exportação** do relatório em Markdown e JSON.
- **Histórico local** das últimas varreduras (só caminho, nota e contagem — nenhum conteúdo de arquivo).

### Regras (resumo)

| Regra | Achado | Severidade | Correção |
|-------|--------|------------|----------|
| CG-000 | YAML inválido | Alta | — |
| CG-001 | Action sem pin de SHA nem cobertura no lockfile | Crítica | ✅ fixa o SHA (ou regenera o lockfile, se houver) |
| CG-002 | `pull_request_target` com token de escrita | Crítica | ✅ troca por `pull_request` |
| CG-003 | Permissões excessivas (`write-all` etc.) | Alta | ✅ reduz para `contents: read` |
| CG-004 | Contexto não confiável interpolado em `run:` | Crítica | ✅ move para `env:` |
| CG-005 | Segredo interpolado direto em `run:` | Crítica | ✅ move para `env:` |
| CG-006 | Download/exfiltração para endpoint externo | Alta | — (decisão humana) |
| CG-007 | Action com histórico de comprometimento (mar/2025) | Alta | ✅ fixa SHA seguro (ou orienta trocar a tag, com lockfile) |
| CG-008 | Sem `actions.lock` | Média | ✅ roda `gh actions-lock` |
| CG-009 | Sem `permissions:` declaradas | Média | ✅ insere `contents: read` |
| CG-010 | Job sem `timeout-minutes` | Média | ✅ insere `timeout-minutes: 30` |
| CG-011 | `GITHUB_TOKEN` entregue a action de terceiros | Alta | — |
| CG-012 | Segredo literal em texto claro no workflow | Crítica | — (revogue o segredo!) |
| CG-013 | Segredo em `env:` global do workflow | Alta | — |
| CG-014 | `curl | bash` sem verificação | Alta | — |

## Como usar

1. Baixe o instalador da [página de releases](https://github.com/ManoelVictorD/ci-guardiao/releases) (Linux `.deb`/`.rpm`/`.AppImage`; Windows `.msi` e macOS `.dmg` no CI) ou rode a partir do código (abaixo).
2. Abra o app, informe a pasta do repositório e clique em **Escanear**.
3. Clique num achado para ver o trecho, a orientação e o botão **Corrigir em 1 clique**.
4. Revise as mudanças com `git diff` antes de commitar.

Sem repositório à mão? Clique em **Carregar exemplo vulnerável** — dois workflows propositalmente inseguros (padrão GhostAction) são copiados para uma pasta temporária e auditados na hora.

## Stack

- **Tauri v2 + Rust** (núcleo: scanner, corretor, nota) — mesma stack do projeto-irmão [guarda-segredos](https://github.com/ManoelVictorD/guarda-segredos).
- **React 19 + Vite + TypeScript** (interface).
- **serde_norway** (fork mantido do `serde_yaml`) para parsear os workflows; a correção edita o **texto** do YAML (nunca re-serializa), preservando comentários e formatação.
- **Decisão de stack registrada:** Rust estava disponível na máquina de build (cargo/rustc 1.100.1) e as dependências de sistema do Tauri (WebKitGTK) foram instaladas por script — por isso Tauri, e não Electron. Ver `docs/architecture.md`.

## Privacidade

- **100% local.** A varredura lê só `.github/workflows` do repositório informado. Nenhum arquivo, segredo ou trecho de workflow é enviado a servidor nenhum.
- A única rede usada é a consulta pública à API do GitHub para resolver o SHA de uma action (`GET /repos/{dono}/{repo}/commits/{tag}` — só o nome da action e a tag; sem autenticação). Sem internet, o corretor usa a tabela embutida de SHAs verificados (`src-tauri/src/known.rs`, verificada em 2026-12-09).
- Os trechos exibidos na interface são **mascarados**: um valor com cara de segredo nunca aparece inteiro (ver `src-tauri/src/masking.rs`).
- A correção nunca escreve fora de `.github/workflows`.

## Testes

```bash
# Front-end (Vitest) — 9 testes
npm test

# Núcleo Rust — 43 testes (36 unitários + 5 de integração + 2 de dogfooding)
cargo test --manifest-path src-tauri/Cargo.toml

# Lint + tipos + formatação
npm run lint && npm run typecheck
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
```

Os testes de integração geram os fixtures em tempo de execução num diretório temporário — nenhum arquivo com segredo (nem falso) é commitado.

## Segurança

- CI com Gitleaks (histórico completo), `npm audit` + `cargo audit` (bloqueantes em HIGH/CRITICAL), Semgrep (SAST, ERROR bloqueia, SARIF no code scanning), Trivy, zizmor (auditoria dos próprios workflows) e verificação do `actions.lock` — todos bloqueantes, pin por SHA completo (A17) + workflow lockfile (A34), permissões mínimas. O workflow de release (tag `v*.*.*`) publica os instaladores com SBOM (SPDX) por SO e proveniência SLSA atestada.
- Dependabot alerts + security updates, secret scanning + push protection habilitados no repositório (após a criação — ver `THREAT-MODEL.md`).
- Modelo de ameaças: [`THREAT-MODEL.md`](THREAT-MODEL.md). Arquitetura: [`docs/architecture.md`](docs/architecture.md).
- Para reportar uma vulnerabilidade, ver [`SECURITY.md`](SECURITY.md).

## Limites honestos

- **Auditoria estática, não execução:** o Guardião lê o YAML; ele não executa o workflow nem detecta problema de runtime (ex.: action que baixa código em runtime).
- **A correção automática é conservadora:** 7 das 14 regras têm correção em 1 clique. As demais exigem decisão humana — o app explica o porquê e o que fazer, mas não adivinha a sua intenção (ex.: trocar `pull_request_target` por `pull_request` muda o comportamento se o workflow precisava de escrita no PR — o aviso está na mensagem da correção).
- **SHA resolvido pela API pública:** sem autenticação, o limite é de 60 requisições/hora por IP; acima disso, o corretor usa a tabela embutida (15 actions) e pede o SHA manual para as demais.
- **Só workflows do GitHub Actions:** outros CIs (GitLab, CircleCI etc.) não são auditados.
- **O `actions.lock` precisa do `gh` autenticado** (`gh auth login`) para ser gerado; sem ele, a correção explica o comando manual.
- **A nota é um guia, não uma garantia:** 100/100 significa "passou nas 14 regras", não "impossível de atacar". Rode o zizmor e revise workflows sensíveis à mão.

## Fontes

- Socket, "GhostAction" (04/dez/2026) — onda de 08/10/2026 em 346 repositórios, expansão para 30 mil+.
- OX Security (nov/2026) — variante wfx-loot: 4.837 contas comprometidas, 1.806+ repositórios com segredos roubados, 8.000+ repositórios com commits maliciosos entre 10 e 12/11/2026.
- GitHub Changelog (28/out/2026) — workflow lockfiles (GA).
- CVE-2026-85259 (01/dez/2026) — Gemini CLI: texto de issue chegava ao agente e executava comando no runner (CVSS 10.0).
- CVE-2025-30066 (mar/2025) — tj-actions/changed-files comprometida; reviewdog/action-setup na mesma campanha.
- OWASP Top 10:2025 — A01, A02, A03, A04, A05, A08 (mapa por achado em `docs/architecture.md`).
- zizmor (auditor de workflows GitHub Actions, CLI) — referência de detecção; o Guardião é a camada em pt-BR com correção, não um fork.

## Licença

MIT — ver [`LICENSE`](LICENSE).

## Canário de detecção (A49)

Este repositório tem um canário de detecção (tripwire) plantado: https://canarytokens.com/static/feedback/stuff/qejwi4cq3ezxqtv9tmy9byr32/submit.aspx

Se essa URL for acessada, um alerta é disparado para o mantenedor — é o alarme de que alguém está sondando o repositório. Não acesse a URL do canário.


Matriz de camadas de testes (baseline A65): [docs/MATRIZ-TESTES.md](docs/MATRIZ-TESTES.md).
