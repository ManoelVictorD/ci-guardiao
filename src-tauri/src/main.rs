// Comandos Tauri: varredura, correção em 1 clique e exemplo embutido.
//
// Os achados vivem em memória no `AppState`: o front-end recebe só a
// versão serializável de `Finding` — com o `snippet` já mascarado (ver
// `masking.rs`). A correção consulta o estado pelo `id` do achado, nunca
// recebe conteúdo de arquivo do front-end.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ci_guardiao::examples;
use ci_guardiao::fixer::{self, FixOutcome};
use ci_guardiao::scanner;
use ci_guardiao::score;
use ci_guardiao::types::{Finding, ScanResult};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::State;

struct AppState {
    findings: Mutex<HashMap<String, Finding>>,
    /// Pasta da última varredura — é nela que a correção escreve.
    scan_root: Mutex<Option<String>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            findings: Mutex::new(HashMap::new()),
            scan_root: Mutex::new(None),
        }
    }
}

fn remember(state: &State<AppState>, root: &str, result: ScanResult) -> ScanResult {
    *state.scan_root.lock().unwrap_or_else(|e| e.into_inner()) = Some(root.to_string());
    let mut map = state.findings.lock().unwrap_or_else(|e| e.into_inner());
    for f in &result.findings {
        map.insert(f.id.clone(), f.clone());
    }
    result
}

#[tauri::command]
fn scan_repo(path: String, state: State<AppState>) -> Result<ScanResult, String> {
    let repo = Path::new(&path);
    let (findings, files) = scanner::audit_repo(repo)?;
    let result = ScanResult {
        repo_path: path.clone(),
        files_scanned: files,
        score: score::score(&findings),
        grade: score::grade(score::score(&findings)).to_string(),
        findings,
        scanned_at: ci_guardiao::timestamp::now_rfc3339_utc(),
    };
    Ok(remember(&state, &path, result))
}

#[tauri::command]
fn apply_fix(id: String, state: State<AppState>) -> Result<FixOutcome, String> {
    let root = state
        .scan_root
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    if root.is_empty() {
        return Err("nenhuma varredura ativa — escaneie a pasta primeiro.".to_string());
    }
    let mut map = state.findings.lock().unwrap_or_else(|e| e.into_inner());
    let Some(finding) = map.get_mut(&id) else {
        return Err("achado não encontrado (re-escaneie a pasta).".to_string());
    };
    let outcome = fixer::apply_fix(Path::new(&root), finding);
    if outcome.applied {
        finding.status = "fixed".to_string();
    }
    Ok(outcome)
}

#[tauri::command]
fn apply_all_fixes(state: State<AppState>) -> Result<Vec<FixOutcome>, String> {
    let root = state
        .scan_root
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    if root.is_empty() {
        return Err("nenhuma varredura ativa — escaneie a pasta primeiro.".to_string());
    }
    let mut map = state.findings.lock().unwrap_or_else(|e| e.into_inner());
    let mut outcomes = vec![];
    // Correções aplicadas da ÚLTIMA linha para a PRIMEIRA: cada correção
    // usa o número da linha da varredura, e inserir linhas no arquivo
    // desloca o que está abaixo — em ordem decrescente, o que já foi
    // corrigido nunca é deslocado por uma correção posterior.
    let mut fixable: Vec<Finding> = map
        .values()
        .filter(|f| f.fixable && f.status == "open")
        .cloned()
        .collect();
    fixable.sort_by(|a, b| b.line.cmp(&a.line).then(a.id.cmp(&b.id)));
    for finding in &fixable {
        let outcome = fixer::apply_fix(Path::new(&root), finding);
        if outcome.applied {
            if let Some(stored) = map.get_mut(&finding.id) {
                stored.status = "fixed".to_string();
            }
        }
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

/// Copia os exemplos vulneráveis embutidos para uma pasta temporária e
/// devolve o caminho — para testar o app sem um repositório à mão.
#[tauri::command]
fn load_example() -> Result<String, String> {
    let base: PathBuf = std::env::temp_dir().join("ci-guardiao-exemplo");
    let wf_dir = base.join(".github").join("workflows");
    std::fs::create_dir_all(&wf_dir).map_err(|e| e.to_string())?;
    std::fs::write(
        wf_dir.join("auditoria-insegura.yml"),
        examples::EXAMPLE_GHOSTACTION,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(wf_dir.join("ci-inseguro.yml"), examples::EXAMPLE_PERMISSOES)
        .map_err(|e| e.to_string())?;
    Ok(base.to_string_lossy().to_string())
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            scan_repo,
            apply_fix,
            apply_all_fixes,
            load_example
        ])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o ci-guardiao");
}
