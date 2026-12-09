//! Nota de segurança do repositório (0–100) e conceito (A–F).
//!
//! A nota começa em 100 e perde pontos por achado, conforme a severidade
//! (ver `rules::Severity::weight`). A nota nunca passa de 100 nem fica
//! abaixo de 0. O conceito é só uma leitura da nota — o que importa é a
//! lista de achados.

use crate::rules::Severity;
use crate::types::Finding;

/// Calcula a nota a partir dos achados.
pub fn score(findings: &[Finding]) -> u8 {
    let lost: u32 = findings.iter().map(|f| f.severity.weight() as u32).sum();
    100u8.saturating_sub(lost.min(100) as u8)
}

/// Conceito a partir da nota.
pub fn grade(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

/// Contagem de achados por severidade, na ordem Crítica → Baixa.
pub fn counts_by_severity(findings: &[Finding]) -> [(Severity, usize); 4] {
    let mut counts = [
        (Severity::Critical, 0),
        (Severity::High, 0),
        (Severity::Medium, 0),
        (Severity::Low, 0),
    ];
    for f in findings {
        if let Some(slot) = counts.iter_mut().find(|(s, _)| *s == f.severity) {
            slot.1 += 1;
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rule;

    fn finding(rule_id: &str) -> Finding {
        let r = rule(rule_id).unwrap();
        Finding {
            id: format!("{rule_id}@ci.yml:1"),
            rule_id: r.id.to_string(),
            title: r.title.to_string(),
            severity: r.severity,
            description: r.description.to_string(),
            file: "ci.yml".to_string(),
            line: 1,
            snippet: String::new(),
            guidance: r.guidance.to_string(),
            fixable: r.fixable,
            owasp: r.owasp.to_string(),
            status: "open".to_string(),
        }
    }

    #[test]
    fn sem_achados_nota_100_conceito_a() {
        assert_eq!(score(&[]), 100);
        assert_eq!(grade(100), "A");
    }

    #[test]
    fn uma_critica_tira_25() {
        assert_eq!(score(&[finding("CG-001")]), 75);
        assert_eq!(grade(75), "B");
    }

    #[test]
    fn nota_nunca_fica_negativa() {
        let many = vec![finding("CG-001"); 10];
        assert_eq!(score(&many), 0);
        assert_eq!(grade(0), "F");
    }

    #[test]
    fn limites_dos_conceitos() {
        assert_eq!(grade(90), "A");
        assert_eq!(grade(89), "B");
        assert_eq!(grade(74), "C");
        assert_eq!(grade(60), "C");
        assert_eq!(grade(59), "D");
        assert_eq!(grade(40), "D");
        assert_eq!(grade(39), "F");
    }
}
