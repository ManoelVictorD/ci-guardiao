//! Dogfooding: o Guardião audita o próprio repositório.
//!
//! O CI deste projeto (`ci.yml` + `actions.lock`) tem que passar limpo
//! pelas próprias regras — se alguma regra nova passar a sinalizar o
//! nosso workflow, este teste quebra e a correção entra na mesma passada
//! (regra 23). O caminho é resolvido a partir do manifesto do crate, por
//! isso o teste funciona em qualquer máquina que rode `cargo test`.

use ci_guardiao::scanner::audit_repo;
use ci_guardiao::score;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn o_proprio_ci_passa_limpo_pelas_proprias_regras() {
    let root = repo_root();
    let (findings, files) = audit_repo(&root).expect("a varredura do próprio repo não pode falhar");
    assert!(
        !files.is_empty(),
        "a varredura não encontrou workflows no próprio repo — o teste está olhando para o lugar errado"
    );
    assert!(
        findings.is_empty(),
        "o CI do ci-guardiao tem {} achado(s) pelas próprias regras — corrigir antes de publicar:\n{}",
        findings.len(),
        findings
            .iter()
            .map(|f| format!("  {} [{:?}] {} — {}", f.rule_id, f.severity, f.file, f.title))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        score::score(&findings),
        100,
        "o score do próprio repo tem que ser 100"
    );
    assert_eq!(
        score::grade(score::score(&findings)),
        "A",
        "a nota do próprio repo tem que ser A"
    );
}

#[test]
fn o_proprio_ci_tem_actions_lock() {
    let lock = repo_root()
        .join(".github")
        .join("workflows")
        .join("actions.lock");
    assert!(
        lock.exists(),
        "actions.lock ausente — o CG-008 do próprio CI exige o lockfile"
    );
}
