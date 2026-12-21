import AvisoAtualizacao from "./components/AvisoAtualizacao";
import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState } from "react";
import FindingsList from "./components/FindingsList";
import ScoreGauge from "./components/ScoreGauge";
import {
  buildJsonReport,
  buildMarkdownReport,
  countsBySeverity,
  downloadText,
} from "./lib/report";
import type {
  Finding,
  FixOutcome,
  ScanHistoryEntry,
  ScanResult,
  Severity,
} from "./lib/types";
import { SEVERITY_LABEL } from "./lib/types";

const HISTORY_KEY = "ci-guardiao:history";
const HISTORY_MAX = 10;

function isHistoryEntry(value: unknown): value is ScanHistoryEntry {
  if (value === null || typeof value !== "object") return false;
  const entry = value as Record<string, unknown>;
  return (
    typeof entry.path === "string" &&
    typeof entry.score === "number" &&
    Number.isFinite(entry.score) &&
    typeof entry.grade === "string" &&
    typeof entry.findings === "number" &&
    Number.isFinite(entry.findings) &&
    typeof entry.at === "string"
  );
}

function loadHistory(): ScanHistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    // Validação de forma (auditoria 12/12): entrada adulterada (null,
    // tipos errados) é descartada em vez de quebrar saveHistory/render.
    return Array.isArray(parsed) ? parsed.filter(isHistoryEntry) : [];
  } catch {
    return [];
  }
}

function saveHistory(entry: ScanHistoryEntry): ScanHistoryEntry[] {
  const next = [entry, ...loadHistory().filter((h) => h.path !== entry.path)].slice(
    0,
    HISTORY_MAX,
  );
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
  } catch {
    // Histórico é conveniência — se o armazenamento falhar, segue sem ele.
  }
  return next;
}


const MSG_SEM_DESKTOP =
  "Esta ação roda no aplicativo desktop do CI Guardião (Tauri), que lê os workflows direto do disco. No navegador ela não tem acesso aos seus arquivos — abra o app desktop para escanear e corrigir.";

// Fora do Tauri, invoke() quebra com TypeError cru em inglês. Detecta o
// ambiente antes e devolve orientação em pt-BR (auditoria 17/12/2026).
function dentroDoDesktop(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function mensagemErro(e: unknown): string {
  if (!dentroDoDesktop()) return MSG_SEM_DESKTOP;
  return e instanceof Error ? e.message : String(e);
}

const HOME_HINT =
  typeof navigator !== "undefined" && navigator.platform.includes("Win")
    ? "Ex.: C:\\Users\\voce\\projetos\\meu-app"
    : "Ex.: /home/voce/projetos/meu-app";

export default function App() {
  const [path, setPath] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [fixingAll, setFixingAll] = useState(false);
  const [fixNotes, setFixNotes] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [filter, setFilter] = useState<Severity | null>(null);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);

  useEffect(() => {
    setHistory(loadHistory());
  }, []);

  const runScan = useCallback(
    async (target?: string) => {
      const repo = (target ?? path).trim();
      if (!repo) {
        setError("Informe a pasta do repositório a auditar.");
        return;
      }
      setScanning(true);
      setError("");
      setMessage("");
      setFixNotes({});
      setFilter(null);
      try {
        const scan = await invoke<ScanResult>("scan_repo", { path: repo });
        setResult(scan);
        setHistory(
          saveHistory({
            path: repo,
            score: scan.score,
            grade: scan.grade,
            findings: scan.findings.length,
            at: scan.scanned_at,
          }),
        );
        setMessage(
          scan.findings.length === 0
            ? `Nenhum achado em ${scan.files_scanned.length} workflow(s). Nota ${scan.score}/100 (conceito ${scan.grade}).`
            : `${scan.findings.length} achado(s) em ${scan.files_scanned.length} workflow(s). Nota ${scan.score}/100 (conceito ${scan.grade}).`,
        );
      } catch (e) {
        setError(dentroDoDesktop() ? `Falha na varredura: ${mensagemErro(e)}` : MSG_SEM_DESKTOP);
      } finally {
        setScanning(false);
      }
    },
    [path],
  );

  const loadExample = useCallback(async () => {
    setError("");
    setMessage("");
    try {
      const examplePath = await invoke<string>("load_example");
      setPath(examplePath);
      await runScan(examplePath);
    } catch (e) {
      setError(dentroDoDesktop() ? `Não consegui carregar o exemplo: ${mensagemErro(e)}` : MSG_SEM_DESKTOP);
    }
  }, [runScan]);

  const fixOne = useCallback(
    async (finding: Finding) => {
      setFixingId(finding.id);
      setError("");
      try {
        const outcome = await invoke<FixOutcome>("apply_fix", { id: finding.id });
        setFixNotes((prev) => ({ ...prev, [finding.id]: outcome.message }));
        if (outcome.applied) {
          await runScan();
        }
      } catch (e) {
        setError(dentroDoDesktop() ? `Falha na correção: ${mensagemErro(e)}` : MSG_SEM_DESKTOP);
      } finally {
        setFixingId(null);
      }
    },
    [runScan],
  );

  const fixAll = useCallback(async () => {
    setFixingAll(true);
    setError("");
    try {
      const outcomes = await invoke<FixOutcome[]>("apply_all_fixes");
      const applied = outcomes.filter((o) => o.applied).length;
      const failed = outcomes.filter((o) => !o.applied);
      const notes: Record<string, string> = {};
      for (const o of outcomes) notes[o.finding_id] = o.message;
      setFixNotes(notes);
      setMessage(
        `${applied} correção(ões) aplicada(s).` +
          (failed.length > 0
            ? ` ${failed.length} achado(s) sem correção automática — veja a orientação de cada um.`
            : ""),
      );
      await runScan();
    } catch (e) {
      setError(dentroDoDesktop() ? `Falha na correção em lote: ${mensagemErro(e)}` : MSG_SEM_DESKTOP);
    } finally {
      setFixingAll(false);
    }
  }, [runScan]);

  const counts = result ? countsBySeverity(result.findings) : null;
  const fixableCount = result ? result.findings.filter((f) => f.fixable && f.status === "open").length : 0;

  return (
    <div className="app">
      <AvisoAtualizacao />
      <header className="app-header">
        <svg
          className="logo"
          width="44"
          height="44"
          viewBox="0 0 48 48"
          role="img"
          aria-label="Logotipo do CI Guardião — escudo verde"
        >
          <rect width="48" height="48" rx="10" fill="#14532d" />
          <polygon
            points="24,9 34,13 34,23 24,39 14,23 14,13"
            fill="#86efac"
          />
          <polyline
            points="19,23 22.5,26.5 29,19"
            fill="none"
            stroke="#14532d"
            strokeWidth="2.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <div>
          <h1>CI Guardião</h1>
          <p className="tagline">
            Auditoria local de workflows GitHub Actions, em pt-BR — com correção em 1 clique.
          </p>
        </div>
        <span className="version">v1.0.0 · 100% local</span>
      </header>

      <main className="app-main">
        <div>
          <section className="card" aria-label="Escanear repositório">
            <h2>Escanear repositório</h2>
            <p className="hint">
              Aponte a pasta de um repositório. O Guardião lê só
              <code> .github/workflows/*.yml</code> — nada é enviado para servidor
              nenhum.
            </p>
            <div className="path-row">
              <input
                type="text"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                placeholder={HOME_HINT}
                aria-label="Pasta do repositório"
                onKeyDown={(e) => {
                  if (e.key === "Enter") void runScan();
                }}
              />
              <button
                type="button"
                className="btn btn-primary"
                disabled={scanning || !path.trim()}
                onClick={() => void runScan()}
              >
                {scanning ? "Varrendo…" : "Escanear"}
              </button>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-block"
              disabled={scanning}
              onClick={() => void loadExample()}
            >
              Carregar exemplo vulnerável (para testar agora)
            </button>
            {scanning && (
              <div className="loading-state" role="status" aria-busy="true">
                Carregando a varredura dos workflows — lendo os arquivos locais, sem enviar nada para fora.
              </div>
            )}
            {error && (
              <div className="error" role="alert">
                {error}
              </div>
            )}
            {message && (
              <div className="message" role="status">
                {message}
              </div>
            )}
          </section>

          {result && counts && (
            <section className="card" aria-label="Nota de segurança">
              <h2>
                Nota de segurança
                <span className={`grade-badge sev-${result.score >= 75 ? "low" : result.score >= 60 ? "medium" : "high"}`}>
                  {result.grade}
                </span>
              </h2>
              <div className="score-wrap">
                <ScoreGauge score={result.score} grade={result.grade} />
                <div className="score-text">
                  <div className="score-number">{result.score}/100</div>
                  <div className="score-label">
                    {result.files_scanned.length} workflow(s) auditado(s)
                    <br />
                    {result.repo_path}
                  </div>
                </div>
              </div>
              <div className="score-counts">
                {(["critical", "high", "medium", "low"] as Severity[]).map((sev) => (
                  <div key={sev} className={`score-count sev-${sev}`}>
                    <div className="n">{counts[sev]}</div>
                    <div className="l">{SEVERITY_LABEL[sev]}</div>
                  </div>
                ))}
              </div>
              {fixableCount > 0 && (
                <button
                  type="button"
                  className="btn btn-primary btn-block"
                  disabled={fixingAll}
                  onClick={() => void fixAll()}
                >
                  {fixingAll
                    ? "Corrigindo…"
                    : `Corrigir tudo (${fixableCount} com correção automática)`}
                </button>
              )}
              <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-small"
                  style={{ flex: 1 }}
                  onClick={() =>
                    downloadText("ci-guardiao-relatorio.md", buildMarkdownReport(result), "text/markdown")
                  }
                >
                  Exportar Markdown
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-small"
                  style={{ flex: 1 }}
                  onClick={() =>
                    downloadText("ci-guardiao-relatorio.json", buildJsonReport(result), "application/json")
                  }
                >
                  Exportar JSON
                </button>
              </div>
              <p className="hint" style={{ marginTop: 12, marginBottom: 0 }}>
                Revise as mudanças com <code>git diff</code> antes de commitar. A
                correção nunca escreve fora de <code>.github/workflows</code>.
              </p>
            </section>
          )}

          <section className="card" aria-label="Por que auditar o CI">
            <h2>Por que auditar o CI?</h2>
            <div className="context-box">
              <p>
                <strong>O workflow é a identidade mais privilegiada do repositório</strong> —
                e a menos vigiada. O <strong>GhostAction</strong> (onda de 08/10/2026, 346
                repositórios, expandindo para 30 mil+) e a variante{" "}
                <strong>wfx-loot</strong> (nov/2026: 4.837 contas comprometidas, segredos
                roubados de 1.806+ repositórios) usaram workflows maliciosos para roubar
                segredos e varrer o histórico Git.
              </p>
              <p>
                Fontes: Socket (09/10/2026) e OX Security (nov/2026); GitHub Changelog
                28/10/2026 (workflow lockfiles); CVE-2026-85259 (Gemini CLI, 01/dez/2026).
              </p>
            </div>
          </section>

          {history.length > 0 && (
            <section className="card" aria-label="Histórico de varreduras">
              <h2>Últimas varreduras</h2>
              <ul className="history-list">
                {history.map((h) => (
                  <li key={`${h.path}-${h.at}`}>
                    <span className="path" title={h.path}>
                      {h.path}
                    </span>
                    <span>
                      {h.score}/100 · {h.findings} achado(s)
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>

        <div>
          <section aria-label="Achados">
            <div className="findings-header">
              <h2>{result ? `Achados (${result.findings.length})` : "Achados"}</h2>
              {result && result.findings.length > 0 && (
                <span className="hint" style={{ margin: 0 }}>
                  Clique num achado para ver o trecho, a orientação e a correção.
                </span>
              )}
            </div>
            {result ? (
              <FindingsList
                findings={result.findings}
                filter={filter}
                onFilter={setFilter}
                fixingId={fixingId}
                fixNotes={fixNotes}
                onFix={(f) => void fixOne(f)}
              />
            ) : (
              <div className="empty-state">
                <svg width="52" height="52" viewBox="0 0 48 48" role="img" aria-label="Escudo">
                  <rect width="48" height="48" rx="10" fill="#14532d" />
                  <polygon points="24,9 34,13 34,23 24,39 14,23 14,13" fill="#86efac" />
                  <polyline
                    points="19,23 22.5,26.5 29,19"
                    fill="none"
                    stroke="#14532d"
                    strokeWidth="2.6"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
                <h3>Nenhuma varredura ainda</h3>
                <p>
                  Informe a pasta de um repositório ou carregue o exemplo vulnerável
                  para ver o Guardião em ação.
                </p>
              </div>
            )}
          </section>
        </div>
      </main>

      <footer className="app-footer">
        CI Guardião 1.0.0 — auditoria 100% local: nenhum arquivo, segredo ou trecho de
        workflow sai da sua máquina. A única rede usada é a consulta pública à API do
        GitHub para resolver o SHA de uma action (só o nome da action e a tag).
      </footer>
    </div>
  );
}
