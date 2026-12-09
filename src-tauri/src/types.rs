//! Tipos compartilhados entre o núcleo Rust e o front-end (via Tauri IPC).
//!
//! O `Finding` que chega ao front-end NUNCA contém um segredo inteiro:
//! o campo `snippet` já vem mascarado (ver `masking.rs`).

use crate::rules::Severity;
use serde::Serialize;

/// Um achado de auditoria em um workflow.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Id estável: `CG-001@.github/workflows/ci.yml:12`.
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    /// Caminho relativo à raiz do repositório auditado.
    pub file: String,
    /// Linha 1-based no arquivo (0 = achado do repositório, sem linha).
    pub line: usize,
    /// Trecho do arquivo (mascarado — nunca contém segredo inteiro).
    pub snippet: String,
    pub guidance: String,
    pub fixable: bool,
    pub owasp: String,
    /// `fixed` quando a correção em 1 clique foi aplicada com sucesso.
    pub status: String,
}

/// Resultado completo de uma varredura.
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub repo_path: String,
    pub files_scanned: Vec<String>,
    pub findings: Vec<Finding>,
    /// Nota de 0 a 100 (ver `score.rs`).
    pub score: u8,
    /// Conceito A–F derivado da nota.
    pub grade: String,
    pub scanned_at: String,
}

/// Resultado de uma tentativa de correção em 1 clique.
#[derive(Debug, Clone, Serialize)]
pub struct FixOutcome {
    pub finding_id: String,
    pub applied: bool,
    /// O que foi feito (ou por que não foi possível corrigir).
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rule;

    #[test]
    fn finding_carrega_metadados_da_regra() {
        let r = rule("CG-001").unwrap();
        let f = Finding {
            id: "CG-001@ci.yml:3".to_string(),
            rule_id: r.id.to_string(),
            title: r.title.to_string(),
            severity: r.severity,
            description: r.description.to_string(),
            file: "ci.yml".to_string(),
            line: 3,
            snippet: "uses: actions/checkout@v5".to_string(),
            guidance: r.guidance.to_string(),
            fixable: r.fixable,
            owasp: r.owasp.to_string(),
            status: "open".to_string(),
        };
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.fixable);
    }
}
