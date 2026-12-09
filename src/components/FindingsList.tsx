import { useState } from "react";
import type { Finding, Severity } from "../lib/types";
import { SEVERITY_LABEL } from "../lib/types";

interface FindingsListProps {
  findings: Finding[];
  filter: Severity | null;
  onFilter: (severity: Severity | null) => void;
  fixingId: string | null;
  fixNotes: Record<string, string>;
  onFix: (finding: Finding) => void;
}

export default function FindingsList({
  findings,
  filter,
  onFilter,
  fixingId,
  fixNotes,
  onFix,
}: FindingsListProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const visible = filter === null ? findings : findings.filter((f) => f.severity === filter);

  if (findings.length === 0) {
    return (
      <div className="empty-state">
        <svg width="44" height="44" viewBox="0 0 48 48" role="img" aria-label="Verificado">
          <circle cx="24" cy="24" r="22" fill="#dcfce7" />
          <polyline
            points="15,25 21,31 33,18"
            fill="none"
            stroke="#14532d"
            strokeWidth="3.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <h3>Nenhum achado</h3>
        <p>
          Os workflows auditados passaram em todas as regras do CI Guardião.
          Continue assim — e rode a varredura de novo quando o workflow mudar.
        </p>
      </div>
    );
  }

  return (
    <div>
      <div className="filter-row" role="group" aria-label="Filtrar por severidade">
        <button
          type="button"
          className="chip"
          aria-pressed={filter === null}
          onClick={() => onFilter(null)}
        >
          Todas ({findings.length})
        </button>
        {(["critical", "high", "medium", "low"] as Severity[]).map((sev) => {
          const n = findings.filter((f) => f.severity === sev).length;
          if (n === 0) return null;
          return (
            <button
              type="button"
              key={sev}
              className="chip"
              aria-pressed={filter === sev}
              onClick={() => onFilter(sev)}
            >
              {SEVERITY_LABEL[sev]} ({n})
            </button>
          );
        })}
      </div>

      {visible.map((finding) => {
        const expanded = expandedId === finding.id;
        const fixed = finding.status === "fixed";
        return (
          <article
            key={finding.id}
            className={`finding${fixed ? " fixed" : ""}`}
            data-testid={`finding-${finding.rule_id}`}
          >
            <button
              type="button"
              className="finding-head"
              aria-expanded={expanded}
              onClick={() => setExpandedId(expanded ? null : finding.id)}
            >
              <span className={`sev-badge sev-${finding.severity}`}>
                {SEVERITY_LABEL[finding.severity]}
              </span>
              <span>
                <span className="finding-title">
                  {finding.rule_id} — {finding.title}
                  {fixed ? " (corrigido)" : ""}
                </span>
                <span className="finding-meta" style={{ display: "block" }}>
                  {finding.file}
                  {finding.line > 0 ? ` · linha ${finding.line}` : ""} · {finding.owasp}
                </span>
              </span>
            </button>
            {expanded && (
              <div className="finding-body">
                <p>{finding.description}</p>
                {finding.snippet && (
                  <>
                    <div className="label">Trecho do workflow</div>
                    <pre className="snippet">{finding.snippet}</pre>
                  </>
                )}
                <div className="label">Como corrigir</div>
                <p>{finding.guidance}</p>
                <div className="finding-actions">
                  {finding.fixable && !fixed && (
                    <button
                      type="button"
                      className="btn btn-primary btn-small"
                      disabled={fixingId === finding.id}
                      onClick={() => onFix(finding)}
                    >
                      {fixingId === finding.id ? "Corrigindo…" : "Corrigir em 1 clique"}
                    </button>
                  )}
                  {!finding.fixable && (
                    <span className="hint">Sem correção automática segura — siga a orientação acima.</span>
                  )}
                </div>
                {fixNotes[finding.id] && (
                  <div className="fix-note" role="status">
                    {fixNotes[finding.id]}
                  </div>
                )}
              </div>
            )}
          </article>
        );
      })}
    </div>
  );
}
