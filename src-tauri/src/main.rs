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

/// Registra o resultado da varredura como o estado ativo.
///
/// Gap 4.1 (bloqueante, auditoria 12/12): antes o mapa de achados NUNCA
/// era limpo — escanear o repo A e depois o B fazia "corrigir tudo"
/// aplicar as correções de A nos arquivos de B (mesmo caminho/linha).
/// Agora cada varredura SUBSTITUI o estado inteiro, com os dois locks
/// tomados na mesma ordem das correções (raiz → achados).
fn remember(state: &AppState, root: &str, result: ScanResult) -> ScanResult {
    let mut scan_root = state.scan_root.lock().unwrap_or_else(|e| e.into_inner());
    let mut map = state.findings.lock().unwrap_or_else(|e| e.into_inner());
    map.clear();
    for f in &result.findings {
        map.insert(f.id.clone(), f.clone());
    }
    *scan_root = Some(root.to_string());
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

fn apply_fix_in(state: &AppState, id: &str) -> Result<FixOutcome, String> {
    // Raiz e achados sob os mesmos locks da varredura: uma varredura nova
    // não pode trocar a raiz no meio de uma correção (gap 4.1).
    let scan_root = state.scan_root.lock().unwrap_or_else(|e| e.into_inner());
    let root = scan_root.clone().unwrap_or_default();
    if root.is_empty() {
        return Err("nenhuma varredura ativa — escaneie a pasta primeiro.".to_string());
    }
    let mut map = state.findings.lock().unwrap_or_else(|e| e.into_inner());
    let Some(finding) = map.get_mut(id) else {
        return Err("achado não encontrado (re-escaneie a pasta).".to_string());
    };
    let outcome = fixer::apply_fix(Path::new(&root), finding);
    if outcome.applied {
        finding.status = "fixed".to_string();
    }
    Ok(outcome)
}

#[tauri::command]
fn apply_fix(id: String, state: State<AppState>) -> Result<FixOutcome, String> {
    apply_fix_in(&state, &id)
}

fn apply_all_fixes_in(state: &AppState) -> Result<Vec<FixOutcome>, String> {
    let scan_root = state.scan_root.lock().unwrap_or_else(|e| e.into_inner());
    let root = scan_root.clone().unwrap_or_default();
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

#[tauri::command]
fn apply_all_fixes(state: State<AppState>) -> Result<Vec<FixOutcome>, String> {
    apply_all_fixes_in(&state)
}

/// Cria a pasta do exemplo num diretório temporário ALEATÓRIO e exclusivo.
///
/// Gap 4.2: antes era o caminho fixo `temp_dir()/ci-guardiao-exemplo` com
/// `create_dir_all` + `write` seguindo symlink — em máquina multiusuário,
/// um symlink pré-plantado fazia o app sobrescrever o alvo. Agora o nome
/// é imprevisível, a criação é exclusiva (`create_dir` falha se já existe,
/// inclusive symlink), as subpastas são criadas uma a uma dentro da pasta
/// nova e os arquivos com `create_new` (nunca segue symlink).
fn create_example_dir() -> Result<PathBuf, String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_err = String::new();
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let suffix = format!(
            "{}-{}-{}",
            std::process::id(),
            nanos,
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let base: PathBuf = std::env::temp_dir().join(format!("ci-guardiao-exemplo-{suffix}"));
        match std::fs::create_dir(&base) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
                }
                let github = base.join(".github");
                let wf_dir = github.join("workflows");
                std::fs::create_dir(&github).map_err(|e| e.to_string())?;
                std::fs::create_dir(&wf_dir).map_err(|e| e.to_string())?;
                for (name, content) in [
                    ("auditoria-insegura.yml", examples::EXAMPLE_GHOSTACTION),
                    ("ci-inseguro.yml", examples::EXAMPLE_PERMISSOES),
                ] {
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(wf_dir.join(name))
                        .map_err(|e| e.to_string())?;
                    file.write_all(content.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
                return Ok(base);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!(
        "não consegui criar a pasta temporária do exemplo: {last_err}"
    ))
}

/// Copia os exemplos vulneráveis embutidos para uma pasta temporária e
/// devolve o caminho — para testar o app sem um repositório à mão.
#[tauri::command]
fn load_example() -> Result<String, String> {
    let base = create_example_dir()?;
    Ok(base.to_string_lossy().to_string())
}

/// Checagem de atualizacao assinada (ESP-08): o plugin updater confere
/// a assinatura minisign do pacote contra a chave publica embutida no
/// tauri.conf.json antes de instalar; pacote sem assinatura valida e
/// recusado pelo proprio plugin (a verificacao nao pode ser desligada).
/// Sem rede ou sem release nova, falha em silencio e o app segue local.
/// A instalacao so acontece com confirmacao da pessoa na interface
/// (comando `instalar_atualizacao`), nunca automatica em silencio.
#[tauri::command]
async fn verificar_atualizacao(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await {
        Ok(Some(update)) => Ok(Some(update.version)),
        Ok(None) => Ok(None),
        Err(_) => Ok(None),
    }
}

#[tauri::command]
async fn instalar_atualizacao(app: tauri::AppHandle) -> Result<bool, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    let update = updater.check().await.map_err(|e| e.to_string())?;
    match update {
        Some(update) => {
            update
                .download_and_install(|_, _| {}, || {})
                .await
                .map_err(|e| e.to_string())?;
            app.restart();
        }
        None => Ok(false),
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            use tauri::Manager;
            if let Some(janela) = app.get_webview_window("main") {
                let _ = janela.unminimize();
                let _ = janela.set_focus();
            }
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            verificar_atualizacao,
            instalar_atualizacao,
            scan_repo,
            apply_fix,
            apply_all_fixes,
            load_example
        ])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o ci-guardiao");
}

#[cfg(test)]
mod tests {
    use super::*;
    use ci_guardiao::rules::Severity;

    fn finding(id: &str) -> Finding {
        Finding {
            id: id.to_string(),
            rule_id: "CG-009".to_string(),
            title: String::new(),
            severity: Severity::Medium,
            description: String::new(),
            file: ".github/workflows/ci.yml".to_string(),
            line: 1,
            snippet: String::new(),
            guidance: String::new(),
            fixable: true,
            owasp: String::new(),
            status: "open".to_string(),
        }
    }

    fn result(root: &str, findings: Vec<Finding>) -> ScanResult {
        ScanResult {
            repo_path: root.to_string(),
            files_scanned: vec![],
            findings,
            score: 0,
            grade: "F".to_string(),
            scanned_at: String::new(),
        }
    }

    #[test]
    fn varredura_nova_apaga_achados_da_anterior() {
        // Gap 4.1 (bloqueante): achado do repo A não pode ser corrigível
        // depois de escanear o repo B.
        let state = AppState::default();
        remember(
            &state,
            "/repo-a",
            result(
                "/repo-a",
                vec![finding("CG-009@.github/workflows/ci.yml:1")],
            ),
        );
        remember(&state, "/repo-b", result("/repo-b", vec![]));
        let err = apply_fix_in(&state, "CG-009@.github/workflows/ci.yml:1").unwrap_err();
        assert!(err.contains("não encontrado"), "{err}");
        // E "corrigir tudo" no repo B não aplica nada do A.
        let outcomes = apply_all_fixes_in(&state).unwrap();
        assert!(outcomes.is_empty());
    }

    #[test]
    fn exemplo_usa_pasta_aleatoria_exclusiva() {
        // Gap 4.2: duas chamadas, duas pastas diferentes, com os arquivos.
        let a = create_example_dir().unwrap();
        let b = create_example_dir().unwrap();
        assert_ne!(a, b);
        for base in [&a, &b] {
            assert!(base
                .join(".github/workflows/auditoria-insegura.yml")
                .is_file());
            assert!(base.join(".github/workflows/ci-inseguro.yml").is_file());
            assert!(!base
                .file_name()
                .unwrap()
                .to_string_lossy()
                .eq("ci-guardiao-exemplo"));
        }
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }
}
