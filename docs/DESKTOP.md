# Desktop (ESP-08): ci-guardiao

Estado da resolução integral ESP-08 de 2026-12-21 (Tauri). Tudo que é
gratuito está aplicado e provado no CI dos 3 sistemas; o que exige
certificado pago está nomeado no fim, com a fonte, sem fingimento.

## Aplicado e provado

- **Instância única** (`tauri-plugin-single-instance`): segunda
  abertura foca a janela existente em vez de disputar estado/cofre.
- **Atualização assinada** (`tauri-plugin-updater`): o app consulta
  `https://github.com/ManoelVictorD/ci-guardiao/releases/latest/download/latest.json`
  e o plugin confere a **assinatura minisign** do pacote contra a
  chave pública embutida em `src-tauri/tauri.conf.json` antes de
  instalar; a verificação não pode ser desligada. A chave privada
  vive só como secret `TAURI_SIGNING_PRIVATE_KEY` do GitHub Actions
  (nunca commitada, nunca exposta); a release assina os artefatos do
  updater (`.sig`) e publica o `latest.json` com as assinaturas.
  A instalação só acontece com confirmação da pessoa
  (`instalar_atualizacao`); sem rede ou sem release nova, a checagem
  falha em silêncio e o app segue local.
- **Capabilities mínimas por janela** (A161):
  `src-tauri/capabilities/default.json` vale só para a janela `main`
  e concede só `core:default`, `updater:default` e
  `process:allow-restart`. Sem arquivo, rede, shell ou diálogo pelo
  front-end: tudo passa pelos comandos Rust validados.
- **CSP fechada** no `tauri.conf.json`: `object-src 'none'`,
  `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`,
  `connect-src 'none'` (o updater roda no Rust, não no webview) e
  `script-src 'self'`. `style-src 'unsafe-inline'` permanece porque
  a interface usa estilos inline do React; nomeado aqui, não escondido.
- **Matriz Windows/macOS/Linux no CI** (runners gratuitos): build dos
  instaladores (Linux deb + AppImage, Windows NSIS, macOS dmg + app)
  e **fumaça com o app aberto de verdade** nos 3 SOs, além da suíte
  Rust (fmt, clippy, testes) e da suíte do front-end.
- **Release com hashes, SBOM e assinatura cosign keyless**: o
  workflow de release gera `SHA256SUMS` de todos os artefatos, SBOM
  SPDX por SO, atestação de proveniência e assinatura Sigstore
  (identidade OIDC do workflow, Rekor) do `SHA256SUMS` e dos
  instaladores, verificada na mesma passada. Conferir um download:
  `cosign verify-blob --bundle SHA256SUMS.sigstore.json --certificate-identity "https://github.com/ManoelVictorD/ci-guardiao/.github/workflows/release.yml@refs/tags/<tag>" --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS`
  e depois `sha256sum -c SHA256SUMS`.
- **macOS com assinatura ad-hoc** (`bundle.macOS.signingIdentity: "-"`):
  bundle íntegro verificável com `codesign --verify`, sem Team ID da
  Apple; o Gatekeeper ainda pede confirmação manual na primeira
  abertura de um download.

## Impossível sem pagar (nomeado, com prova)

- **Windows Authenticode**: certificado pago de autoridade
  certificadora ou Microsoft Azure Artifact Signing (a partir de
  US$ 9.99/mês; pessoa física restrita a EUA/Canadá). Rota gratuita
  para código aberto: **SignPath Foundation** (gratuito para projeto
  OSS elegível; exige aplicação do mantenedor, política de
  assinatura pública, MFA e aprovação manual de cada release).
  Condições oficiais: https://signpath.org/terms.html . Enquanto a
  aplicação não for feita e aprovada, o instalador Windows sai sem
  Authenticode, com integridade pela assinatura minisign do updater,
  SHA256SUMS e cosign. Nenhum documento declara Authenticode.
- **macOS Developer ID + notarização**: exige Apple Developer
  Program, US$ 99 por ano (fonte oficial:
  https://developer.apple.com/programs/enroll/ ). Sem isso não há
  notarização; vale a assinatura ad-hoc acima.
