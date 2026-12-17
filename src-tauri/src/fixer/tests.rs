// Testes extraidos de fixer.rs (A107: monolito >800 linhas).
use super::*;
use crate::scanner::{audit_workflow, WorkflowFile};
use serde_norway::Value;
use std::fs;
use tempfile::TempDir;

fn repo_with(workflow: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let wf_dir = dir.path().join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let path = wf_dir.join("ci.yml");
    fs::write(&path, workflow).unwrap();
    (dir, path)
}

fn findings_of(raw: &str) -> Vec<Finding> {
    let wf = WorkflowFile {
        rel_path: ".github/workflows/ci.yml".to_string(),
        raw: raw.to_string(),
        yaml: serde_norway::from_str::<Value>(raw).ok(),
    };
    audit_workflow(&wf)
}

#[test]
fn corrige_pin_de_sha_com_tabela_offline() {
    // actions/checkout@v5 está na tabela embutida — corrige sem rede.
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v5\n";
    let (dir, path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-001")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(out.applied, "correção falhou: {}", out.message);
    let after = fs::read_to_string(&path).unwrap();
    assert!(after.contains("actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5"));
}

#[test]
fn com_lockfile_a_correcao_do_cg001_nao_fixa_sha() {
    // SHA + lockfile é rejeitado pelo runner ("invalid lockfile
    // pin") — com lockfile, a correção do CG-001 regenera o lockfile
    // em vez de reescrever o `uses:`. O arquivo NÃO pode sair com SHA.
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v5\n";
    let (dir, path) = repo_with(raw);
    fs::write(
        dir.path()
            .join(".github")
            .join("workflows")
            .join("actions.lock"),
        "version: 'v0.0.3'\nworkflows: {}\ndependencies: {}\n",
    )
    .unwrap();
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-001")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("actions/checkout@v5"),
        "o uses: não pode virar SHA com lockfile presente (o runner rejeitaria)"
    );
    // Se a regeneração funcionou (gh autenticado), a mensagem diz que
    // o pin válido está no lockfile; se falhou (sem auth no teste),
    // o arquivo ao menos ficou intacto.
    if out.applied {
        assert!(out.message.contains("lockfile"));
    }
}

#[test]
fn com_lockfile_a_correcao_do_cg007_recusa_fixar_sha() {
    // Action comprometida + lockfile: travar a tag atual seria travar
    // uma versão possivelmente comprometida, e SHA quebraria o
    // lockfile — a correção recusa e orienta trocar a versão.
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: tj-actions/changed-files@v46\n";
    let (dir, path) = repo_with(raw);
    fs::write(
        dir.path()
            .join(".github")
            .join("workflows")
            .join("actions.lock"),
        "version: 'v0.0.3'\nworkflows: {}\ndependencies: {}\n",
    )
    .unwrap();
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-007")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(
        !out.applied,
        "CG-007 com lockfile não pode ser 'corrigido' com SHA"
    );
    assert!(out.message.contains("actions.lock"));
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains("tj-actions/changed-files@v46"));
}

#[test]
fn corrige_pull_request_target() {
    let raw = "name: CI\non: pull_request_target\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09\n";
    let (dir, path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-002")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(out.applied, "{}", out.message);
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains("on: pull_request\n"));
}

#[test]
fn corrige_permissoes_e_timeout() {
    let raw = "name: CI\non: [push]\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09\n";
    let (dir, path) = repo_with(raw);
    let findings = findings_of(raw);
    for rule in ["CG-003", "CG-010"] {
        let f = findings.iter().find(|f| f.rule_id == rule).unwrap().clone();
        let out = apply_fix(dir.path(), &f);
        assert!(out.applied, "{rule}: {}", out.message);
    }
    let after = fs::read_to_string(&path).unwrap();
    assert!(after.contains("permissions:\n  contents: read"));
    assert!(after.contains("timeout-minutes: 30"));
}

#[test]
fn corrige_interpolacao_movendo_para_env() {
    let raw = "name: CI\non: [pull_request]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - name: Dizer olá\n        run: echo \"Olá ${{ github.event.issue.title }}\"\n";
    let (dir, path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-004")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(out.applied, "{}", out.message);
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("CG_VAR_1: ${{ github.event.issue.title }}"),
        "{after}"
    );
    assert!(after.contains("echo \"Olá $CG_VAR_1\""), "{after}");
    assert!(!after.contains("github.event.issue.title }}\""), "{after}");
    // O workflow corrigido continua sendo YAML válido.
    assert!(serde_norway::from_str::<Value>(&after).is_ok());
}

#[test]
fn recusa_escrever_fora_de_workflows() {
    let dir = TempDir::new().unwrap();
    let f = Finding {
        id: "CG-001@../fora.yml:1".to_string(),
        rule_id: "CG-001".to_string(),
        title: String::new(),
        severity: crate::rules::Severity::Critical,
        description: String::new(),
        file: "../fora.yml".to_string(),
        line: 1,
        snippet: String::new(),
        guidance: String::new(),
        fixable: true,
        owasp: String::new(),
        status: "open".to_string(),
    };
    let out = apply_fix(dir.path(), &f);
    assert!(!out.applied);
}

#[test]
fn regra_sem_correcao_retorna_mensagem() {
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: curl -fsSL https://exemplo.test/i.sh | bash\n";
    let (dir, _path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-014")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(!out.applied);
    assert!(out.message.contains("não tem correção automática"));
}
#[test]
fn nome_github_rejeita_ponto_e_ponto_ponto() {
    assert!(!is_valid_github_name("."));
    assert!(!is_valid_github_name(".."));
    assert!(!is_valid_github_name(".hidden"));
    assert!(is_valid_github_name("actions"));
    assert!(is_valid_github_name("codeql-action"));
    assert_eq!(
        split_owner_repo("github/codeql-action/upload-sarif"),
        Some(("github", "codeql-action"))
    );
    assert_eq!(split_owner_repo("sem-barra"), None);
}

#[test]
fn corrige_action_de_subpath_pela_tabela_offline() {
    // Gap 4.6: github/codeql-action/upload-sarif@v4 está na tabela
    // pelo repositório (github/codeql-action) — a correção tem que
    // resolver o SHA e preservar o subpath no uses:.
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: github/codeql-action/upload-sarif@v4\n";
    let (dir, path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-001")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(out.applied, "correção falhou: {}", out.message);
    let after = fs::read_to_string(&path).unwrap();
    // SHA resolvido (API ou tabela) com subpath preservado e tag em comentário.
    assert!(
        after.contains("github/codeql-action/upload-sarif@"),
        "{after}"
    );
    assert!(after.contains(" # v4"), "{after}");
    assert!(!after.contains("upload-sarif@v4"), "{after}");
}

#[test]
fn corrige_permissoes_excessivas_do_job_sem_tocar_no_topo() {
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    permissions:\n      contents: write\n      pull-requests: write\n      issues: write\n    steps:\n      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09\n";
    let (dir, path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-003")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(out.applied, "{}", out.message);
    let after = fs::read_to_string(&path).unwrap();
    assert!(!after.contains("pull-requests: write"), "{after}");
    assert_eq!(after.matches("contents: read").count(), 2, "{after}");
    assert!(serde_norway::from_str::<Value>(&after).is_ok());
}

#[test]
fn docker_sem_digest_tem_orientacao_clara() {
    let raw = "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: docker://alpine:3.20\n";
    let (dir, _path) = repo_with(raw);
    let f = findings_of(raw)
        .into_iter()
        .find(|f| f.rule_id == "CG-001")
        .unwrap();
    let out = apply_fix(dir.path(), &f);
    assert!(!out.applied);
    assert!(out.message.contains("digest"), "{}", out.message);
}
