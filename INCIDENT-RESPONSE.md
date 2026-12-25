# Plano de resposta a incidente — ci-guardiao

> Documento curto (baseline A26/A64): quem age, como conter, prazo, como
> comunicar e como registrar. Vale para vulnerabilidade no código, segredo
> vazado, dependência comprometida ou site fora do ar. Exercício tabletop
> simulado registrado em 13/12/2026 (fechamento da auditoria integral);
> próximo exercício trimestral até 2027-03-13.

## 1. Quem age

- **Responsável:** Manoel Victor Duarte (mantenedor do repositório).
- **Canal de reporte:** ver `SECURITY.md` (reporte privado; nunca issue
  pública para vulnerabilidade). Voz/vídeo/rosto não autenticam pedido
  sensível (deepfake — baseline A63): confirmar por canal conhecido.

## 2. Como conter (por tipo)

| Cenário | Contenção imediata |
|---|---|
| Segredo commitado | Revogar/rotacionar **antes** de apagar do histórico; verificar secret scanning + Gitleaks + TruffleHog |
| Dependência vulnerável/maliciosa | Fixar versão corrigida ou remover; match no CISA KEV = correção imediata (A60) |
| Action de CI comprometida | Voltar ao SHA anterior no `actions.lock`; revisar runs afetados; rotacionar segredos se houve exfiltração |
| Site/Pages comprometido ou fora do ar | Reverter o deploy (commit anterior), conferir CSP/security.txt e o console silencioso (A39) |
| Conta GitHub suspeita | Revogar tokens/sessões, revisar acessos e commits recentes, ativar passkey |

## 3. Prazos

- **Crítico (exploração ativa ou segredo vazado):** contenção em até 24 h.
- **Alto:** correção em até 7 dias. **Médio/baixo:** próximo ciclo, com
  registro no THREAT-MODEL.

## 4. Como comunicar

- Usuários: issue/Release notes no GitHub com o que houve, o que foi feito
  e o que cada um deve fazer. Se houver dado pessoal envolvido, avaliar
  comunicação à ANPD e aos titulares conforme a LGPD (ver THREAT-MODEL).

## 5. Como registrar

- Post-mortem curto (o que houve, causa raiz, correção, teste de regressão
  que impede a volta — A69, lição para a baseline) e THREAT-MODEL atualizado
  na mesma passada (baseline viva). MTTD/MTTR registrados quando houver
  incidente real ou simulado (A64).

## Comando de incidente (ESP-10, 2026-12-25)

O Guardião audita workflows do GitHub Actions no aparelho de quem
usa, sem mandar código para fora. Incidente é o veredito dele
falhar justamente onde importa: deixar passar workflow malicioso
que rouba segredo, como nas ondas GhostAction e wfx-loot, ou a
correção em um clique quebrar o workflow de quem confiou.

Sinais de abertura: relato pelo e-mail do `SECURITY.md` com
workflow real que passou limpo sendo perigoso, achado de falso
positivo que bloqueia repositório legítimo em escala, ou
capacidade do Tauri concedida além do necessário em
`src-tauri/tauri.conf.json`. O limiar é um caso reproduzível com
fixture: se o workflow perigoso entra em `fixtures/` e o Guardião
não aponta, o incidente está declarado.

Papéis nomeados, exercidos em sequência por Manoel Victor Duarte:

- Comandante: decide se a regra defeituosa sai em correção
  imediata ou se a versão afetada é desaconselhada nas Releases
  até corrigir.
- Operações: reproduz com a fixture, corrige a regra no núcleo
  Rust ou na interface, roda clippy, testes Rust e Vitest nos três
  sistemas da matriz e gera instaladores novos.
- Comunicação: avisa no repositório qual padrão escapava, como
  conferir manualmente enquanto a correção não chega e quais
  versões estavam afetadas, sem publicar segredo de ninguém.

Contenção pelo desenho: o front-end não tem capability de shell
nem de opener e a CSP usa `connect-src 'none'`, então o aplicativo
não abre destino externo nem vaza o que leu. Reversão é voltar à
release anterior, pois o histórico de auditorias e o relatório
mascarado ficam locais.

Documento vivo: nota datada única no repositório com o caso
reproduzido, decisão, próxima ação e hora da próxima atualização.
Encerra com a fixture perigosa reprovada pelo Guardião, matriz de
sistemas verde e instalador novo publicado.
