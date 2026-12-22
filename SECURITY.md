# Política de Segurança — CI Guardião

## Como reportar uma vulnerabilidade

**Não abra uma issue pública** para vulnerabilidades de segurança.

Envie um e-mail para **victorduarterabelo@gmail.com** com o assunto
`[ci-guardiao] Vulnerabilidade de segurança`, descrevendo:

1. O que você encontrou e onde (arquivo/linha, se houver).
2. Como reproduzir (passos mínimos).
3. O impacto que você avalia.

Prazo de resposta: até **7 dias úteis** para o primeiro retorno; correção
de itens críticos em até **30 dias** após a confirmação.

## O que este projeto faz com os seus dados

- **Nada sai da sua máquina.** A varredura lê só `.github/workflows` do
  repositório que você informou. Nenhum arquivo, segredo ou trecho de
  workflow é enviado a servidor nenhum.
- A única rede usada é a consulta pública à API do GitHub para resolver o
  SHA de uma action (só o nome da action e a tag; sem autenticação).
- O histórico de varreduras fica no `localStorage` do app (só caminho,
  nota e contagem — nenhum conteúdo de arquivo).
- Os trechos exibidos na interface são mascarados: um valor com cara de
  segredo nunca aparece inteiro.

## Escopo da auditoria deste repositório

- CI com Gitleaks (histórico completo), `npm audit` + `cargo audit`
  (bloqueantes em HIGH/CRITICAL), Semgrep (SAST), Trivy, zizmor e
  verificação do `actions.lock` — todos bloqueantes.
- Dependabot alerts + security updates, secret scanning + push protection
  habilitados.
- Modelo de ameaças: [`THREAT-MODEL.md`](THREAT-MODEL.md).

## O que está fora do escopo

- Vulnerabilidades em dependências de terceiros (reporte ao mantenedor
  da dependência; o Dependabot deste repositório abre o PR de correção).
- Problemas de usabilidade ou falsos positivos das regras (abra uma issue
  normal — são bem-vindos).

## Versões suportadas

| Versão | Suporte de segurança |
|---|---|
| 1.0.x (atual: 1.0.0, tag v1.0.0) | Sim, correções de segurança |
| anteriores a 1.0 | Não |

## Release imutável

- Tag publicada nunca é movida, reescrita ou reutilizada. Correção sai
  sempre em versão nova, com incremento de patch no SemVer.
- Artefato de release nunca é substituído: o workflow de release falha
  se a release da tag já existir, sem sobrescrever arquivo publicado.
- Cada release publica SBOM SPDX, arquivo `SHA256SUMS` com o checksum
  SHA-256 dos artefatos e atestação de proveniência do build. Confira o
  checksum antes de usar qualquer artefato baixado.
