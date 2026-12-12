//! Correção em 1 clique.
//!
//! Toda correção edita o TEXTO do workflow (nunca re-serializa o YAML),
//! preservando comentários e formatação. Antes de escrever, o corretor
//! confere que o arquivo está dentro de `<repo>/.github/workflows`
//! (baseline D2 — nenhum handler escreve fora da pasta permitida).
//!
//! O SHA de uma action é resolvido nesta ordem:
//! 1. API pública do GitHub (`/repos/{owner}/{repo}/commits/{ref}`) —
//!    só envia o nome da action e a tag; nenhum dado do repositório sai.
//! 2. Tabela embutida de SHAs verificados (`known.rs`) — fallback offline.
//!    Se nenhuma das duas resolver, a correção falha com mensagem clara
//!    (nunca escreve um SHA inventado).

use crate::known::{compromised, known_sha};
use crate::types::Finding;
pub use crate::types::FixOutcome;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

static USES_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s*-\s+uses:\s*)([^\s@]+)@([^\s#]+)(.*)$").unwrap());
static INTERPOLATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{\s*([^{}]+?)\s*\}\}").unwrap());

/// Garante que `file` (relativo à raiz do repo) está em `.github/workflows`.
fn workflow_path(repo: &Path, file: &str) -> Result<PathBuf, String> {
    let repo_canon = repo
        .canonicalize()
        .map_err(|e| format!("não consegui resolver a pasta do repositório: {e}"))?;
    let base = repo_canon.join(".github").join("workflows");
    let target = repo_canon.join(file);
    let target_canon = target.canonicalize().unwrap_or_else(|_| target.clone());
    if !target_canon.starts_with(&base) {
        return Err("o arquivo está fora de .github/workflows — correção recusada".to_string());
    }
    Ok(target)
}

fn read_lines(path: &Path) -> Result<Vec<String>, String> {
    // Gap 4.3: reler o workflow na correção com o mesmo teto da varredura.
    let raw = crate::scanner::read_capped_string(path, crate::scanner::MAX_WORKFLOW_BYTES)?;
    Ok(raw.lines().map(str::to_string).collect())
}

fn write_lines(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut out = lines.join("\n");
    out.push('\n');
    std::fs::write(path, out).map_err(|e| format!("não consegui escrever {}: {e}", path.display()))
}

/// Nome de owner/repo/tag válido para interpolar na URL da API do GitHub:
/// só ASCII alfanumérico, `-`, `_`, `.` (e `/` nunca — o separador é fixo).
/// Sem isto, um valor vindo do workflow (ex.: `owner/repo@ref` com
/// `../` ou caracteres de controle) seria interpolado cru na URL.
fn is_valid_github_name(s: &str) -> bool {
    // Gap 4.6: "." e ".." passavam e montavam URL com travessia de caminho.
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.starts_with('.')
        && s.len() <= 100
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Separa `owner/repo[/subpath]` — o repositório são os DOIS primeiros
/// segmentos (gap 4.6: action de subpath como
/// `github/codeql-action/upload-sarif@v4` nunca resolvia o SHA).
fn split_owner_repo(action: &str) -> Option<(&str, &str)> {
    let mut parts = action.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner, repo))
}

/// Resolve o SHA de `owner/repo@ref` (API pública, com fallback offline).
fn resolve_sha(owner: &str, repo: &str, tag: &str) -> Result<String, String> {
    // Passada 3 (11/12/2026): validar os componentes ANTES de montar a
    // URL — o host é fixo, mas um `tag` com `../` ou espaço mudaria o
    // caminho consultado; o SHA devolvido também é validado (40 hex).
    if !is_valid_github_name(owner) || !is_valid_github_name(repo) || !is_valid_github_name(tag) {
        return Err(format!(
            "owner/repo@ref inválido para resolver SHA: {owner}/{repo}@{tag} (só letras, dígitos, '-', '_' e '.')"
        ));
    }
    // 1. API pública do GitHub (10 s de timeout; sem autenticação).
    let url = format!("https://api.github.com/repos/{owner}/{repo}/commits/{tag}");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("ci-guardiao/1.0.0")
        .build()
        .map_err(|e| e.to_string())?;
    if let Ok(resp) = client.get(&url).send() {
        if let Ok(json) = resp.json::<serde_json::Value>() {
            if let Some(sha) = json.get("sha").and_then(|v| v.as_str()) {
                if sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Ok(sha.to_string());
                }
            }
        }
    }
    // 2. Tabela embutida (offline).
    if let Some(sha) = known_sha(&format!("{owner}/{repo}"), tag) {
        return Ok(sha.to_string());
    }
    Err(format!(
        "não consegui resolver o SHA de {owner}/{repo}@{tag} (sem internet e fora da tabela de SHAs verificados). Confira o SHA no repositório da action e fixe manualmente."
    ))
}

/// Indentação (espaços) do início da linha.
fn indent_of(line: &str) -> String {
    line.chars().take_while(|c| *c == ' ').collect()
}

/// Existe `actions.lock` no repositório? Se existir, o pin de SHA NÃO
/// pode ser aplicado: o runner REJEITA `uses:` com SHA quando há
/// lockfile ("invalid lockfile pin") — o mecanismo certo é tag no YAML +
/// commit no lockfile (ver `scanner::ActionsLock`).
fn lockfile_exists(repo: &Path) -> bool {
    repo.join(".github")
        .join("workflows")
        .join("actions.lock")
        .exists()
}

fn fix_pin_sha(repo: &Path, finding: &Finding) -> Result<String, String> {
    // Com lockfile, a correção certa é REGENERAR o lockfile (que trava o
    // commit da tag), nunca reescrever o `uses:` com SHA — SHA + lockfile
    // é rejeitado pelo runner. Exceção: action comprometida (CG-007),
    // que nunca pode ser travada pela tag atual sem conferir a versão.
    if lockfile_exists(repo) && finding.rule_id == "CG-001" {
        return fix_actions_lock(repo, finding).map(|m| {
            format!(
                "{m} A tag continua no workflow — o commit travado agora está no lockfile, que é o pin válido com lockfile."
            )
        });
    }
    if lockfile_exists(repo) && finding.rule_id == "CG-007" {
        return Err(
            "o repositório usa `actions.lock`: troque a tag por uma versão posterior ao incidente de mar/2025 (conferindo o changelog oficial) e regenere o lockfile com `gh actions-lock` — fixar SHA direto quebraria a verificação do lockfile."
                .to_string(),
        );
    }
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    let idx = finding.line.saturating_sub(1);
    let line = lines
        .get(idx)
        .ok_or("linha do achado fora do arquivo")?
        .clone();
    // Docker não tem `@tag` no formato de action — a checagem vem antes da
    // regex de `uses:` para a orientação ser a certa (gap 4.6).
    if line.contains("uses: docker://") {
        return Err(
            "action Docker sem digest: fixe a imagem pelo digest (`docker://imagem@sha256:<digest>`) conferindo o digest no registro oficial — a correção automática não resolve digest de imagem."
                .to_string(),
        );
    }
    let caps = USES_LINE_RE.captures(&line).ok_or(
        "a linha não tem mais um `uses:` no formato esperado — o arquivo mudou desde a varredura",
    )?;
    let action = caps[2].to_string();
    let tag = caps[3].to_string();
    let (owner, name) =
        split_owner_repo(&action).ok_or("action sem `dono/nome` — não sei resolver o SHA")?;
    // CG-007: action comprometida — só fixa SHA de versão posterior ao
    // incidente; a tabela embutida só tem versões seguras.
    if compromised(&format!("{owner}/{name}")).is_some() {
        let sha = known_sha(&format!("{owner}/{name}"), &tag).ok_or_else(|| {
            format!(
                "{action} foi comprometida em mar/2025 e a tag @{tag} não está na tabela de versões seguras. Use uma versão posterior ao incidente com SHA verificado no repositório oficial."
            )
        })?;
        lines[idx] = format!("{}@{sha} # {tag}", caps[1].to_string() + &action);
        write_lines(&path, &lines)?;
        return Ok(format!(
            "{action}@{tag} → SHA fixo {sha} (versão segura, posterior ao incidente de mar/2025)"
        ));
    }
    let sha = resolve_sha(owner, name, &tag)?;
    let suffix = caps[4].trim();
    let comment = if suffix.is_empty() {
        format!(" # {tag}")
    } else {
        format!(" {suffix}")
    };
    lines[idx] = format!("{}{action}@{sha}{comment}", &caps[1]);
    write_lines(&path, &lines)?;
    Ok(format!("{action}@{tag} → SHA fixo {sha}"))
}

fn fix_pull_request_target(repo: &Path, finding: &Finding) -> Result<String, String> {
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    let idx = finding.line.saturating_sub(1);
    let line = lines
        .get(idx)
        .ok_or("linha do achado fora do arquivo")?
        .clone();
    if !line.contains("pull_request_target") {
        return Err(
            "o gatilho mudou desde a varredura — re-escaneie antes de corrigir".to_string(),
        );
    }
    lines[idx] = line.replacen("pull_request_target", "pull_request", 1);
    write_lines(&path, &lines)?;
    Ok("gatilho `pull_request_target` trocado por `pull_request`. ATENÇÃO: se o workflow precisava de escrita no PR (ex.: comentar resultado), declare a permissão mínima no job e revise o fluxo — `pull_request` em fork roda só com leitura por padrão.".to_string())
}

fn fix_permissions_block(repo: &Path, finding: &Finding) -> Result<String, String> {
    // Achado de job (snippet "job <nome>: permissions: ...") corrige o
    // bloco DO JOB — nunca o do topo (gap 4.4).
    if let Some(rest) = finding.snippet.strip_prefix("job ") {
        if let Some((job_name, _)) = rest.split_once(": permissions") {
            return fix_job_permissions_block(repo, finding, job_name.trim());
        }
    }
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    // Localiza o `permissions:` do topo (indentação 0).
    let start = lines
        .iter()
        .position(|l| l.starts_with("permissions:"))
        .ok_or("bloco `permissions:` não encontrado — o arquivo mudou desde a varredura")?;
    // Fim do bloco: primeira linha depois dele com indentação 0 (ou fim).
    let mut end = start + 1;
    while end < lines.len() {
        let l = &lines[end];
        if l.trim().is_empty() {
            end += 1;
            continue;
        }
        if !l.starts_with(' ') && !l.starts_with('\t') {
            break;
        }
        end += 1;
    }
    let replacement = vec!["permissions:".to_string(), "  contents: read".to_string()];
    lines.splice(start..end, replacement);
    write_lines(&path, &lines)?;
    Ok("permissões do topo reduzidas para `contents: read`. Confira se algum job precisa de permissão extra e declare-a no job, com o menor escopo.".to_string())
}

/// Reduz o `permissions:` de UM job para `contents: read`, preservando a
/// indentação. Localiza o job pela chave e o bloco dentro dele.
fn fix_job_permissions_block(
    repo: &Path,
    finding: &Finding,
    job_name: &str,
) -> Result<String, String> {
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    let job_key = format!("{job_name}:");
    let job_idx = lines
        .iter()
        .position(|l| l.trim() == job_key)
        .ok_or("job do achado não encontrado — o arquivo mudou desde a varredura")?;
    let job_indent = indent_of(&lines[job_idx]).len();
    // Bloco permissions dentro do job (antes do próximo job de mesma indentação).
    let mut perm_idx: Option<usize> = None;
    for (i, l) in lines.iter().enumerate().skip(job_idx + 1) {
        if l.trim().is_empty() {
            continue;
        }
        let ind = indent_of(l).len();
        if ind <= job_indent {
            break;
        }
        if l.trim_start().starts_with("permissions:") {
            perm_idx = Some(i);
            break;
        }
    }
    let start = perm_idx.ok_or("bloco `permissions:` do job não encontrado — re-escaneie")?;
    let perm_indent = indent_of(&lines[start]);
    let mut end = start + 1;
    while end < lines.len() {
        let l = &lines[end];
        if l.trim().is_empty() {
            end += 1;
            continue;
        }
        if indent_of(l).len() <= perm_indent.len() {
            break;
        }
        end += 1;
    }
    let replacement = vec![
        format!("{perm_indent}permissions:"),
        format!("{perm_indent}  contents: read"),
    ];
    lines.splice(start..end, replacement);
    write_lines(&path, &lines)?;
    Ok(format!(
        "permissões do job `{job_name}` reduzidas para `contents: read`. Confira se ele precisa de algum escopo extra e declare só esse escopo."
    ))
}

fn fix_missing_permissions(repo: &Path, finding: &Finding) -> Result<String, String> {
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    // Insere logo após a linha `name:` — ou no topo, se não houver.
    let insert_at = lines
        .iter()
        .position(|l| l.starts_with("name:"))
        .map(|i| i + 1)
        .unwrap_or(0);
    lines.insert(insert_at, "permissions:".to_string());
    lines.insert(insert_at + 1, "  contents: read".to_string());
    lines.insert(insert_at + 2, String::new());
    write_lines(&path, &lines)?;
    let _ = finding;
    Ok("bloco `permissions: contents: read` inserido no topo do workflow.".to_string())
}

fn fix_timeout(repo: &Path, finding: &Finding) -> Result<String, String> {
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    // A partir da linha do job, procura o `runs-on:` dele.
    let start = finding.line.saturating_sub(1);
    let mut runs_on: Option<usize> = None;
    for (i, l) in lines.iter().enumerate().skip(start + 1) {
        let trimmed = l.trim_start();
        if trimmed.starts_with("runs-on:") {
            runs_on = Some(i);
            break;
        }
        // Outro job (mesma indentação da chave do job) = fim da busca.
        if !l.trim().is_empty() && !l.starts_with(' ') && !l.starts_with('\t') {
            break;
        }
        if i > start + 40 {
            break;
        }
    }
    let idx =
        runs_on.ok_or("não encontrei o `runs-on:` do job — o arquivo mudou desde a varredura")?;
    let indent = indent_of(&lines[idx]);
    lines.insert(idx + 1, format!("{indent}timeout-minutes: 30"));
    write_lines(&path, &lines)?;
    Ok("`timeout-minutes: 30` adicionado ao job.".to_string())
}

/// Encontra a linha `run:` de um passo, subindo a partir de `from_line`.
fn find_run_key(lines: &[String], from_line: usize) -> Option<usize> {
    let mut i = from_line;
    loop {
        let l = lines.get(i)?;
        let t = l.trim_start();
        if t.starts_with("run:") || t.starts_with("- run:") {
            return Some(i);
        }
        // Chegou ao início do passo (`- name:` / `- uses:` / `- run:`).
        if t.starts_with("- ") {
            return None;
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn fix_interpolation(repo: &Path, finding: &Finding) -> Result<String, String> {
    let path = workflow_path(repo, &finding.file)?;
    let mut lines = read_lines(&path)?;
    let script_start = finding.line.saturating_sub(1);
    let run_idx = find_run_key(&lines, script_start)
        .ok_or("não encontrei o `run:` deste passo — o arquivo mudou desde a varredura")?;
    let run_line = lines[run_idx].clone();
    let run_indent = indent_of(&run_line);

    // Coleta as interpolações no bloco do script (linhas após `run:` com
    // indentação maior, mais a própria linha `run:` quando é de uma linha).
    let mut exprs: Vec<String> = vec![];
    let mut scan_end = run_idx;
    // Linha do `run:` em si (forma `run: echo "..."`).
    for cap in INTERPOLATION_RE.captures_iter(&run_line) {
        let expr = cap[1].trim().to_string();
        if !exprs.contains(&expr) {
            exprs.push(expr);
        }
    }
    let mut i = run_idx + 1;
    while i < lines.len() {
        let l = &lines[i];
        if l.trim().is_empty() {
            i += 1;
            continue;
        }
        let ind = indent_of(l);
        if ind.len() <= run_indent.len() {
            break;
        }
        for cap in INTERPOLATION_RE.captures_iter(l) {
            let expr = cap[1].trim().to_string();
            if !exprs.contains(&expr) {
                exprs.push(expr);
            }
        }
        scan_end = i;
        i += 1;
    }
    if exprs.is_empty() {
        return Err(
            "nenhuma interpolação encontrada no passo — o arquivo mudou desde a varredura"
                .to_string(),
        );
    }
    // Nomes de variável sem colisão com o que já existe no arquivo.
    let joined = lines.join("\n");
    let mut vars: Vec<(String, String)> = vec![];
    let mut n = 1;
    for expr in &exprs {
        loop {
            let var = format!("CG_VAR_{n}");
            n += 1;
            if !joined.contains(&var) {
                vars.push((var, expr.clone()));
                break;
            }
        }
    }
    // Reescreve as ocorrências no script (qualquer espaçamento dentro
    // de `${{ ... }}`).
    let rewrite = |text: &str| -> String {
        INTERPOLATION_RE
            .replace_all(text, |caps: &regex::Captures| {
                let expr = caps[1].trim();
                match vars.iter().find(|(_, e)| e == expr) {
                    Some((var, _)) => format!("${var}"),
                    None => caps[0].to_string(),
                }
            })
            .into_owned()
    };
    lines[run_idx] = rewrite(&run_line);
    for line in &mut lines[run_idx + 1..=scan_end] {
        let new = rewrite(line);
        *line = new;
    }
    // Insere (ou estende) o `env:` do passo, logo antes do `run:`.
    // O `env:` pode estar antes OU depois do `run:` — procura nos dois
    // lados, dentro do passo (entre o `- ` do passo e o próximo `- `).
    // Quando o passo é `- run: ...` (sem `name:`), o `env:` fica dois
    // espaços à direita do traço.
    let dash_run = run_line.trim_start().starts_with("- run:");
    let env_indent = if dash_run {
        format!("{run_indent}  ")
    } else {
        run_indent.clone()
    };
    let entry_indent = format!("{env_indent}  ");
    let step_dash_indent = if dash_run {
        run_indent.len()
    } else {
        run_indent.len().saturating_sub(2)
    };
    let mut step_start = run_idx;
    while step_start > 0 {
        let t = lines[step_start].trim_start();
        if t.starts_with("- ") && indent_of(&lines[step_start]).len() == step_dash_indent {
            break;
        }
        step_start -= 1;
    }
    let mut step_end = scan_end + 1;
    while step_end < lines.len() {
        let t = lines[step_end].trim_start();
        if t.starts_with("- ") && indent_of(&lines[step_end]).len() == step_dash_indent {
            break;
        }
        step_end += 1;
    }
    let mut existing_env: Option<usize> = None;
    for (j, line) in lines.iter().enumerate().take(step_end).skip(step_start) {
        if j == run_idx {
            continue;
        }
        let t = line.trim_start();
        if indent_of(line) == env_indent && t.starts_with("env:") {
            existing_env = Some(j);
            break;
        }
    }
    match existing_env {
        Some(env_idx) => {
            // Anexa as entradas logo após a linha `env:`.
            for (k, (var, expr)) in vars.iter().enumerate() {
                lines.insert(
                    env_idx + 1 + k,
                    format!("{entry_indent}{var}: ${{{{ {expr} }}}}"),
                );
            }
        }
        None => {
            let mut block = vec![format!("{env_indent}env:")];
            for (var, expr) in &vars {
                block.push(format!("{entry_indent}{var}: ${{{{ {expr} }}}}"));
            }
            // Passo `- run: ...`: o `env:` vai DEPOIS do `run:` (é chave
            // do mesmo passo); nos demais, vai logo antes do `run:`.
            let at = if dash_run { scan_end + 1 } else { run_idx };
            for (k, b) in block.into_iter().enumerate() {
                lines.insert(at + k, b);
            }
        }
    }
    write_lines(&path, &lines)?;
    let names: Vec<String> = vars.iter().map(|(v, _)| v.clone()).collect();
    Ok(format!(
        "interpolações movidas para `env:` do passo ({}). O script agora lê as variáveis no shell.",
        names.join(", ")
    ))
}

fn fix_actions_lock(repo: &Path, _finding: &Finding) -> Result<String, String> {
    // Gap 4.6: timeout no comando — `gh` travado (rede/auth) não pode
    // travar o app para sempre.
    let mut child = std::process::Command::new("gh")
        .args(["actions-lock"])
        .current_dir(repo)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "o `gh` (GitHub CLI) não está instalado ou não rodou ({e}). Gere o lockfile manualmente: `gh actions-lock` na raiz do repositório."
            )
        })?;
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let output = loop {
        match child.try_wait() {
            Ok(Some(_)) => break child.wait_with_output().map_err(|e| e.to_string())?,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(
                        "`gh actions-lock` passou de 120 s e foi encerrado. Rode manualmente na raiz do repositório e confira a autenticação do `gh`."
                            .to_string(),
                    );
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("falha aguardando o `gh actions-lock`: {e}")),
        }
    };
    if output.status.success() {
        Ok("`actions.lock` gerado com `gh actions-lock` (commit exato de cada action, inclusive transitivas).".to_string())
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "`gh actions-lock` falhou: {}. Rode manualmente na raiz do repositório.",
            err.trim()
        ))
    }
}

/// Aplica a correção de um achado. Retorna o resultado (aplicado ou não,
/// com a mensagem para o usuário).
pub fn apply_fix(repo: &Path, finding: &Finding) -> FixOutcome {
    let result = match finding.rule_id.as_str() {
        "CG-001" | "CG-007" => fix_pin_sha(repo, finding),
        "CG-002" => fix_pull_request_target(repo, finding),
        "CG-003" => fix_permissions_block(repo, finding),
        "CG-009" => fix_missing_permissions(repo, finding),
        "CG-010" => fix_timeout(repo, finding),
        "CG-004" | "CG-005" => fix_interpolation(repo, finding),
        "CG-008" => fix_actions_lock(repo, finding),
        _ => Err(
            "esta regra não tem correção automática segura — siga a orientação do achado."
                .to_string(),
        ),
    };
    match result {
        Ok(message) => FixOutcome {
            finding_id: finding.id.clone(),
            applied: true,
            message,
        },
        Err(message) => FixOutcome {
            finding_id: finding.id.clone(),
            applied: false,
            message,
        },
    }
}

#[cfg(test)]
mod tests {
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
}
