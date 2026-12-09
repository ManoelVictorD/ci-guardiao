//! Tabelas de referência embutidas no binário.
//!
//! 1. **SHAs verificados** das actions mais usadas — verificados na API
//!    pública do GitHub em 2026-12-09 (ver `docs/architecture.md`). São o
//!    fallback offline da correção em 1 clique: sem internet, o fixador usa
//!    esta tabela; com internet, ele resolve o SHA ao vivo e esta tabela
//!    só é usada quando a API falha. A tabela tem data de verificação e
//!    deve ser atualizada quando sair versão nova da action (o Dependabot
//!    do próprio repositório avisa quando os pins do CI ficam velhos).
//! 2. **Actions com histórico de comprometimento** (mar/2025) — usadas
//!    pela regra CG-007.

/// Data em que os SHAs abaixo foram verificados na API do GitHub.
pub const KNOWN_SHA_VERIFIED_AT: &str = "2026-12-09";

/// (action, tag, sha completo) — SHAs verificados em 2026-12-09.
pub const KNOWN_SHAS: &[(&str, &str, &str)] = &[
    (
        "actions/checkout",
        "v5",
        "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
    ),
    (
        "actions/setup-node",
        "v4",
        "49933ea5288caeca8642d1e84afbd3f7d6820020",
    ),
    (
        "actions/setup-python",
        "v5",
        "a26af69be951a213d495a4c3e4e4022e16d87065",
    ),
    (
        "actions/cache",
        "v4",
        "0057852bfaa89a56745cba8c7296529d2fc39830",
    ),
    (
        "actions/upload-artifact",
        "v4",
        "ea165f8d65b6e75b540449e92b4886f43607fa02",
    ),
    (
        "actions/download-artifact",
        "v4",
        "d3f86a106a0bac45b974a628896c90dbdf5c8093",
    ),
    (
        "dtolnay/rust-toolchain",
        "stable",
        "39008827e6b4319a349e9a42dfc90579dd25f1ca",
    ),
    (
        "Swatinem/rust-cache",
        "v2",
        "d1527c8f67ef9af357290475d4af4b0fab8f12e0",
    ),
    (
        "rustsec/audit-check",
        "v2.0.0",
        "69366f33c96575abad1ee0dba8212993eecbe998",
    ),
    (
        "gitleaks/gitleaks-action",
        "v2",
        "ff98106e4c7b2bc287b24eaf42907196329070c7",
    ),
    (
        "aquasecurity/trivy-action",
        "v0.33.1",
        "b6643a29fecd7f34b3597bc6acb0a98b03d33ff8",
    ),
    (
        "github/codeql-action",
        "v4",
        "915412ff23e8b7659517e607487dbeae018f2934",
    ),
    (
        "ossf/scorecard-action",
        "v2.4.2",
        "05b42c624433fc40578a4040d5cf5e36ddca8cde",
    ),
    (
        "actions/dependency-review-action",
        "v4",
        "2031cfc080254a8a887f58cffee85186f0e49e48",
    ),
    (
        "returntocorp/semgrep-action",
        "v1",
        "713efdd345f3035192eaa63f56867b88e63e4e5d",
    ),
];

/// SHA verificado na tabela embutida, se houver.
pub fn known_sha(action: &str, tag: &str) -> Option<&'static str> {
    KNOWN_SHAS
        .iter()
        .find(|(a, t, _)| *a == action && *t == tag)
        .map(|(_, _, s)| *s)
}

/// Action com histórico de comprometimento (incidente de mar/2025).
/// (action, descrição do incidente, versão segura mínima)
pub const COMPROMISED_ACTIONS: &[(&str, &str, &str)] = &[
    (
        "tj-actions/changed-files",
        "Comprometida em 14/mar/2025 (CVE-2025-30066): versões publicadas durante o incidente executavam código que vazava segredos do runner. O incidente atingiu milhares de repositórios.",
        "versão posterior a 14/mar/2025, só com SHA verificado",
    ),
    (
        "reviewdog/action-setup",
        "Comprometida na mesma campanha de mar/2025 que o tj-actions/changed-files: a versão publicada durante o incidente executava código malicioso no runner.",
        "versão posterior a mar/2025, só com SHA verificado",
    ),
];

pub fn compromised(action: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    COMPROMISED_ACTIONS.iter().find(|(a, _, _)| *a == action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabela_de_sha_tem_shas_validos() {
        for (action, tag, sha) in KNOWN_SHAS {
            assert_eq!(sha.len(), 40, "{action}@{tag}: SHA com tamanho errado");
            assert!(
                sha.chars().all(|c| c.is_ascii_hexdigit()),
                "{action}@{tag}: SHA com caractere inválido"
            );
        }
        assert!(!KNOWN_SHAS.is_empty());
    }

    #[test]
    fn consulta_por_action_e_tag() {
        assert_eq!(
            known_sha("actions/checkout", "v5"),
            Some("fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09")
        );
        assert_eq!(known_sha("actions/checkout", "v4"), None);
        assert_eq!(known_sha("acao/inexistente", "v1"), None);
    }
}
