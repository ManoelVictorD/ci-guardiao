//! A46 (cargo-fuzz): o scanner do ci-guardiao audita workflows YAML de
//! repositórios — entrada não confiável (qualquer workflow que alguém
//! commita pode ser auditado). O alvo alimenta `audit_workflow` com
//! texto YAML arbitrário e exige que a auditoria nunca entre em pânico:
//! YAML inválido vira achado (CG-000) em vez de quebrar a varredura
//! (baseline A10). Entradas acima de 64 KiB são descartadas (o scanner
//! já limita arquivos a 1 MB em `load_workflow`; o fuzz trabalha com
//! amostras curtas para a corrida de 60 s render).

#![no_main]

use ci_guardiao::scanner::{audit_workflow, WorkflowFile};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let wf = WorkflowFile {
        rel_path: "fuzz.yml".to_string(),
        raw: text.to_string(),
        yaml: serde_norway::from_str(text).ok(),
    };
    // Não pode entrar em pânico: qualquer achado é dado, nunca crash.
    let _findings = audit_workflow(&wf);
});
