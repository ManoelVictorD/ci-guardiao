//! Catálogo de regras de auditoria de workflows GitHub Actions.
//!
//! Cada regra tem: id estável (`CG-001`…), severidade, título, descrição em
//! pt-BR, orientação de correção e se a correção automática é segura.
//! As regras implementam, para workflows, os controles da baseline do
//! projeto (A17 SHA pin, A23 permissões mínimas, A34 texto não confiável
//! e workflow lockfiles) e o mapa OWASP Top 10:2025 (A03 cadeia de
//! suprimentos, A05 injeção, A08 integridade de software/dados).
//!
//! Fontes das regras (ver README.md e docs/architecture.md):
//! - GhostAction (Socket, 04/dez/2026) e wfx-loot (OX Security, nov/2026)
//! - GitHub Changelog 28/out/2026 (workflow lockfiles GA)
//! - CVE-2026-85259 (Gemini CLI, 01/dez/2026)
//! - tj-actions/changed-files e reviewdog/action-setup (mar/2025,
//!   CVE-2025-30066 para o changed-files)

use serde::Serialize;

/// Severidade do achado. O peso na nota aparece em `score.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Peso subtraído da nota (100) por achado desta severidade.
    pub fn weight(self) -> u8 {
        match self {
            Severity::Critical => 25,
            Severity::High => 12,
            Severity::Medium => 6,
            Severity::Low => 3,
        }
    }

    pub fn label_pt(self) -> &'static str {
        match self {
            Severity::Critical => "Crítica",
            Severity::High => "Alta",
            Severity::Medium => "Média",
            Severity::Low => "Baixa",
        }
    }
}

/// Uma regra de auditoria.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    /// O que está errado, em pt-BR, numa frase.
    pub description: &'static str,
    /// Como corrigir, em pt-BR (o que a correção em 1 clique faz, ou o
    /// passo manual quando não há correção automática segura).
    pub guidance: &'static str,
    /// `true` quando existe correção automática segura no `fixer`.
    pub fixable: bool,
    /// Categoria OWASP Top 10:2025 correspondente (baseline A30).
    pub owasp: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "CG-000",
        title: "Workflow com YAML inválido",
        severity: Severity::High,
        description: "O arquivo não pôde ser lido como YAML — nenhum outro achado foi verificado nele. Um workflow inválido pode falhar silenciosamente ou rodar diferente do esperado.",
        guidance: "Corrija a sintaxe do YAML (indentação, dois-pontos, aspas) e rode a varredura de novo. Não há correção automática segura.",
        fixable: false,
        owasp: "A02 — Configuração insegura",
    },
    Rule {
        id: "CG-001",
        title: "Action sem pin de SHA nem cobertura no lockfile",
        severity: Severity::Critical,
        description: "A action é referenciada por tag ou branch (ex.: @v4, @main) e não está travada no `actions.lock`. Tag é mutável: quem controla o repositório da action — ou quem o compromete — pode trocar o código por baixo sem você perceber. Tag COBERTA pelo lockfile é pin válido (o runner executa o commit travado, não o que a tag aponta).",
        guidance: "Fixe o commit exato (SHA de 40 caracteres) e mantenha a tag como comentário — ou, se o repositório usa `actions.lock`, regenere o lockfile com `gh actions-lock` para travar a tag. A correção em 1 clique resolve o SHA pela API pública do GitHub (ou pela tabela embutida de SHAs verificados) e reescreve o `uses:` — com lockfile, ela regenera o lockfile em vez de fixar SHA (SHA + lockfile é rejeitado pelo runner). O Dependabot mantém os pins atualizados depois.",
        fixable: true,
        owasp: "A03 — Falhas na cadeia de suprimentos",
    },
    Rule {
        id: "CG-002",
        title: "pull_request_target executa código do PR com token de escrita",
        severity: Severity::Critical,
        description: "O gatilho `pull_request_target` roda no contexto do branch base, com o GITHUB_TOKEN de escrita — e qualquer checkout do código do PR dentro dele executa código de quem abriu o PR. É o vetor central do GhostAction e do wfx-loot.",
        guidance: "Prefira o gatilho `pull_request` (só leitura por padrão em fork). Se precisar mesmo do `pull_request_target`, nunca faça checkout do código do PR nem execute script dele; rode só passos fixos e revisados. A correção em 1 clique troca o gatilho por `pull_request` — revise se o workflow dependia de escrita no PR.",
        fixable: true,
        owasp: "A01 — Controle de acesso quebrado",
    },
    Rule {
        id: "CG-003",
        title: "Permissões excessivas no workflow",
        severity: Severity::High,
        description: "O workflow pede mais permissão do que precisa (`write-all` ou escrita no topo). Um workflow comprometido com token amplo escreve no repositório, apaga releases e vaza segredos.",
        guidance: "Declare `permissions: contents: read` no topo e suba a permissão só no job que precisa, com o menor escopo (ex.: `pull-requests: write` só no job que comenta no PR). A correção em 1 clique reduz o topo para `contents: read` — confira depois se algum job precisa de permissão extra e declare-a no job.",
        fixable: true,
        owasp: "A01 — Controle de acesso quebrado",
    },
    Rule {
        id: "CG-004",
        title: "Contexto não confiável interpolado em `run:`",
        severity: Severity::Critical,
        description: "Título, corpo ou outro campo vindo de quem abriu issue/PR/comentário foi interpolado direto no shell (`${{ github.event... }}`). O atacante escreve `$(comando)` no título e o runner executa — é o vetor da CVE-2026-85259 (Gemini CLI).",
        guidance: "Nunca interpole contexto não confiável no `run:`. Passe o valor por `env:` e leia a variável no shell (`$VAR`). A correção em 1 clique move cada interpolação para um `env:` do passo e reescreve o script.",
        fixable: true,
        owasp: "A05 — Injeção",
    },
    Rule {
        id: "CG-005",
        title: "Segredo interpolado direto no `run:`",
        severity: Severity::Critical,
        description: "Um segredo (`${{ secrets... }}`) foi interpolado direto no comando do shell. O GitHub mascara segredos no log, mas erro, `set -x` ou uma ferramenta que imprima o ambiente expõe o valor.",
        guidance: "Passe o segredo por `env:` e leia a variável no shell. A correção em 1 clique move a interpolação para um `env:` do passo.",
        fixable: true,
        owasp: "A04 — Falhas criptográficas",
    },
    Rule {
        id: "CG-006",
        title: "Download ou exfiltração para endpoint externo",
        severity: Severity::High,
        description: "O workflow baixa ou envia dados para um endereço fora da lista de destinos conhecidos (GitHub, npm, PyPI, crates.io). O GhostAction exfiltrava segredos e o histórico Git para um servidor externo exatamente assim.",
        guidance: "Confira o destino: ele é um endereço que você reconhece e confia? Se for legítimo, fixe a URL completa (com https) e, quando possível, verifique o checksum do que foi baixado. Se não reconhecer, remova o passo. Não há correção automática segura para este achado.",
        fixable: false,
        owasp: "A08 — Falhas de integridade de software/dados",
    },
    Rule {
        id: "CG-007",
        title: "Action com histórico de comprometimento",
        severity: Severity::High,
        description: "A action usada foi comprometida no passado (tj-actions/changed-files e reviewdog/action-setup, mar/2025) e está sendo usada sem pin de SHA e sem cobertura no lockfile — ou seja, sem garantia de qual código vai rodar.",
        guidance: "Use a action somente com SHA fixo de uma versão posterior ao incidente, conferindo o changelog no repositório oficial — ou troque por uma alternativa mantida. A correção em 1 clique fixa o SHA da versão corrigida quando ela está na tabela de SHAs verificados. Com `actions.lock`, troque a tag por uma versão segura e regenere o lockfile (`gh actions-lock`) — fixar SHA direto quebraria a verificação do lockfile.",
        fixable: true,
        owasp: "A03 — Falhas na cadeia de suprimentos",
    },
    Rule {
        id: "CG-008",
        title: "Sem workflow lockfile (`actions.lock`)",
        severity: Severity::Medium,
        description: "O repositório não tem `.github/workflows/actions.lock`. O lockfile (GA em 28/out/2026) registra o commit exato de cada action, inclusive as transitivas, e o CI falha se ele estiver desatualizado — é o sucessor do pin por SHA.",
        guidance: "Gere o lockfile com `gh actions-lock` na raiz do repositório e mantenha-o atualizado com o Dependabot. A correção em 1 clique roda `gh actions-lock` se o `gh` estiver instalado; sem ele, rode o comando manualmente.",
        fixable: true,
        owasp: "A03 — Falhas na cadeia de suprimentos",
    },
    Rule {
        id: "CG-009",
        title: "Sem `permissions:` declaradas (herda o padrão do repositório)",
        severity: Severity::Medium,
        description: "O workflow não declara `permissions:` e herda o padrão do repositório — que pode ser amplo. Permissão que não foi pedida explicitamente não deveria existir.",
        guidance: "Declare `permissions: contents: read` no topo do workflow e suba só o necessário, por job. A correção em 1 clique insere o bloco no topo.",
        fixable: true,
        owasp: "A01 — Controle de acesso quebrado",
    },
    Rule {
        id: "CG-010",
        title: "Job sem `timeout-minutes`",
        severity: Severity::Medium,
        description: "O job não tem limite de tempo: o padrão do GitHub é 360 minutos. Um passo travado (ou malicioso) segura o runner por horas e queima minutos de CI.",
        guidance: "Declare `timeout-minutes:` em cada job, com um teto compatível com o que ele faz (30 minutos cobre a maioria dos jobs). A correção em 1 clique insere `timeout-minutes: 30` em cada job sem o campo.",
        fixable: true,
        owasp: "A02 — Configuração insegura",
    },
    Rule {
        id: "CG-011",
        title: "GITHUB_TOKEN entregue a action de terceiros",
        severity: Severity::High,
        description: "O `GITHUB_TOKEN` (ou `github.token`) foi passado como entrada para uma action de terceiros. A action recebe um token com os escopos do workflow e pode usá-lo para qualquer coisa que o token permita.",
        guidance: "Passe o token só para actions que você confia e que precisam dele — de preferência actions oficiais (`actions/*`) ou com SHA fixo. Se a action só precisa ler o repositório, avalie usar um token de leitura dedicado. Não há correção automática segura.",
        fixable: false,
        owasp: "A01 — Controle de acesso quebrado",
    },
    Rule {
        id: "CG-012",
        title: "Segredo literal em texto claro no workflow",
        severity: Severity::Critical,
        description: "Um valor com cara de segredo (token, chave, senha) está escrito direto no arquivo YAML. Segredo commitado é segredo vazado — o histórico do Git é público e permanente.",
        guidance: "Revogue o segredo AGORA (ele já está comprometido, mesmo que o repositório seja privado) e mova-o para um GitHub Secret, lendo-o via `${{ secrets.NOME }}` em `env:`. Apagar do arquivo não basta: o valor continua no histórico — é preciso reescrever o histórico ou revogar. Não há correção automática segura.",
        fixable: false,
        owasp: "A04 — Falhas criptográficas",
    },
    Rule {
        id: "CG-013",
        title: "Segredo em `env:` global do workflow",
        severity: Severity::High,
        description: "Um segredo foi colocado no `env:` do topo do workflow — ele fica disponível para TODOS os jobs e passos, inclusive os que não precisam dele, ampliando a superfície de vazamento.",
        guidance: "Mova o segredo para o `env:` do job (ou do passo) que realmente usa. Não há correção automática segura: só quem conhece o workflow sabe qual job precisa do segredo.",
        fixable: false,
        owasp: "A04 — Falhas criptográficas",
    },
    Rule {
        id: "CG-014",
        title: "`curl | bash` — instalação remota sem verificação",
        severity: Severity::High,
        description: "O workflow baixa um script da internet e o executa direto no shell (`curl ... | bash`). Se o servidor for comprometido — ou a conexão interceptada — o código executado é o do atacante.",
        guidance: "Baixe o arquivo, confira o checksum (ou a assinatura) publicado pelo mantenedor e só então execute. Se o instalador oferecer verificação, use-a. Não há correção automática segura.",
        fixable: false,
        owasp: "A08 — Falhas de integridade de software/dados",
    },
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_unicos_e_no_formato() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(r.id.starts_with("CG-"), "id fora do formato: {}", r.id);
            assert!(seen.insert(r.id), "id duplicado: {}", r.id);
            assert!(!r.title.is_empty());
            assert!(!r.description.is_empty());
            assert!(!r.guidance.is_empty());
            assert!(!r.owasp.is_empty());
        }
        assert!(
            RULES.len() >= 14,
            "catálogo tem menos regras que o esperado"
        );
    }
}
