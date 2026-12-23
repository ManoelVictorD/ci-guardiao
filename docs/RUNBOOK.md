# Runbook de operação: CI Guardião

Procedimento de operação derivado do README, dos workflows em
`.github/workflows/` e de `docs/ROLLBACK.md` e `docs/SLO.md` deste
repositório. Sem endpoint, contato ou etapa inventados: o que não
existe aqui não está neste roteiro.

## Escopo

Aplicativo desktop (Tauri v2 e Rust) que audita workflows do GitHub Actions localmente, em pt-BR, com correção em 1 clique. Não há site nem servidor deste projeto: a operação é a do aplicativo instalado e a das releases.

## Subida local

- Desenvolvimento: `npm ci`, `npm run dev` para a interface Vite e
  `npm run tauri` para o aplicativo desktop.
- Verificação: `npm test`, `npm run lint` e `npm run typecheck`,
  conforme o README.

## Publicação

- Publicação é release: tag no padrão `v*.*.*` dispara
  `.github/workflows/release.yml`, que gera os instaladores da página
  de releases (Linux `.deb`, `.rpm` e `.AppImage`; Windows `.msi` e
  macOS `.dmg` no CI, conforme o README).
- Não há GitHub Pages nem deploy de site neste repositório.

## Saúde e verificação

- Saúde é o CI da `main` verde (`ci.yml`) e os artefatos da última
  release íntegros na página de releases; não existe endpoint de
  saúde para sondar.
- Antes de taguear: suíte verde, lint e typecheck limpos e varredura
  de exemplo abrindo o aplicativo.

## Incidente

- Instalador quebrado ou falso positivo em workflow alheio: reproduza com o arquivo do relato, sem segredo real, corrija com teste e publique nova release; nunca peça ao usuário que envie segredo para diagnóstico.
- Registre o que foi observado, o commit em produção e o horário
  antes de corrigir; correção entra pelo fluxo normal, com CI verde,
  nunca por edição direta no artefato publicado.
- Vulnerabilidade ou segredo exposto nunca vai para issue pública:
  siga o canal privado de `SECURITY.md` e o roteiro de
  `INCIDENT-RESPONSE.md` quando ele existir na raiz.

## Rollback

- Identifique a última release ou tag boa em GitHub Releases.
- Restaure o artefato dela (no Pages, redeploy do commit da tag; em
  serviço ou binário, a imagem ou o instalador da release), sem tocar
  dado do usuário, conforme `docs/ROLLBACK.md`.
- Verifique depois da restauração: página ou serviço abrindo, console
  limpo e suíte verde no commit restaurado.
- Registre causa e correção no `CHANGELOG.md` antes de nova release.

## Contatos e papéis

- Mantenedor: conta `ManoelVictorD` no GitHub, dona deste repositório.
- Dúvida de uso e bug: templates de issue do repositório, sem dado
  pessoal nem segredo, conforme `SUPPORT.md`.
- Segurança: somente o relato privado descrito em `SECURITY.md`.
- Não há plantão, telefone nem e-mail de suporte publicados neste
  repositório; não prometa prazo de resposta que não esteja em
  `SUPPORT.md` ou `docs/SLO.md`.
