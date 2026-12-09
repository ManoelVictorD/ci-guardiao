# Verificação de console — regra 24 / item A39 (console silencioso)

Data: 2026-12-09 · Verificado por: Pôti (builder) · Build verificado: `dist/` (Vite, produção)

Re-verificado em 09/12/2026 após o bump de dependências da auditoria dupla
(vitest 5.1.2, typescript-eslint 8.75.0, tauri 2.13.0): mesmo resultado, 0 mensagens.

## Resultado

**0 mensagens de console — PASS.**

Nenhuma mensagem de nenhum nível (log, info, warning, error) foi emitida
pela página. O app React renderizou por completo no DOM (cabeçalho
"CI Guardião", texto de privacidade, caixa de contexto GhostAction).

## Como foi verificado (leitura REAL do console, não inspeção de código)

```bash
# 1. Servir o build de produção localmente
cd dist && python3 -m http.server 8931   # → 200 em /index.html

# 2. Abrir no Chromium headless com o log de console no stderr
~/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell \
  --headless --disable-gpu --no-sandbox \
  --enable-logging=stderr --v=0 --virtual-time-budget=8000 \
  --dump-dom http://127.0.0.1:8931/ > /tmp/ci-guardiao-dom.html 2> /tmp/ci-guardiao-console.log

# 3. Contar mensagens de console da página
grep -c CONSOLE /tmp/ci-guardiao-console.log   # → 0
```

Saída: `EXIT=0`, `CONSOLE_LINES=0`, DOM renderizado com 3.431 bytes.

## Observações

- O Chromium usado foi o `chrome-headless-shell` do cache do Playwright
  (`~/.cache/ms-playwright/chromium_headless_shell-1255`), porque o
  `/opt/meta-chromium/chrome` aborta nesta VM com
  `Hatch WebGL domain policy is required for browser startup` (erro de
  política do wrapper, não da página).
- O `stderr` do navegador contém apenas ruído de infra do próprio
  Chromium (bluetooth/dbus indisponível no container) — nenhuma linha
  `CONSOLE`, ou seja, nenhuma mensagem emitida pela página.
- O app Tauri embute o mesmo `dist/`; não há outro caminho de código que
  emita console (o código-fonte não contém `console.log`/`console.warn`/
  `console.error` — verificado por `grep` em `src/`).
