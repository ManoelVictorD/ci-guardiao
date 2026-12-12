import type { Finding, ScanResult, Severity } from "./types";
import { SEVERITY_LABEL, SEVERITY_ORDER } from "./types";

/** Contagem de achados por severidade (ordem Crítica → Baixa). */
export function countsBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

/** Filtra achados pela severidade (`null` = todas). */
export function filterFindings(
  findings: Finding[],
  severity: Severity | null,
): Finding[] {
  if (severity === null) return findings;
  return findings.filter((f) => f.severity === severity);
}

/** Relatório em Markdown — o que é exportado nunca contém segredo inteiro:
 *  os snippets já chegam mascarados do núcleo Rust. */
export function buildMarkdownReport(result: ScanResult): string {
  const counts = countsBySeverity(result.findings);
  const lines: string[] = [
    "# Relatório de auditoria — CI Guardião",
    "",
    `- **Repositório:** \`${result.repo_path}\``,
    `- **Data:** ${result.scanned_at}`,
    `- **Nota:** ${result.score}/100 (conceito ${result.grade})`,
    `- **Workflows auditados:** ${result.files_scanned.length}`,
    `- **Achados:** ${result.findings.length} (Crítica: ${counts.critical} · Alta: ${counts.high} · Média: ${counts.medium} · Baixa: ${counts.low})`,
    "",
  ];
  if (result.findings.length === 0) {
    lines.push("Nenhum achado. Os workflows auditados passaram em todas as regras.");
    return lines.join("\n");
  }
  for (const severity of SEVERITY_ORDER) {
    const group = result.findings.filter((f) => f.severity === severity);
    if (group.length === 0) continue;
    lines.push(`## ${SEVERITY_LABEL[severity]} (${group.length})`, "");
    for (const f of group) {
      lines.push(`### ${f.rule_id} — ${f.title}`);
      lines.push("");
      lines.push(`- **Arquivo:** \`${f.file}\`${f.line > 0 ? ` (linha ${f.line})` : ""}`);
      lines.push(`- **OWASP Top 10:2025:** ${f.owasp}`);
      lines.push(`- **Corrigível em 1 clique:** ${f.fixable ? "sim" : "não"}`);
      lines.push(`- **Status:** ${f.status === "fixed" ? "corrigido" : "aberto"}`);
      lines.push("");
      lines.push(f.description);
      lines.push("");
      if (f.snippet) {
        // Cerca maior que qualquer sequência de crases do snippet
        // (gap 4.5): ``` dentro do trecho não quebra o Markdown.
        const longestRun = Math.max(
          0,
          ...(f.snippet.match(/`+/g) ?? []).map((run) => run.length),
        );
        const fence = "`".repeat(Math.max(3, longestRun + 1));
        lines.push(`${fence}yaml`);
        lines.push(f.snippet);
        lines.push(fence);
        lines.push("");
      }
      lines.push(`**Como corrigir:** ${f.guidance}`);
      lines.push("");
    }
  }
  lines.push(
    "---",
    "",
    "Gerado pelo CI Guardião 1.0.0 (auditoria local — nada foi enviado a servidor).",
  );
  return lines.join("\n");
}

/** Relatório em JSON (mesmo conteúdo, para automação). */
export function buildJsonReport(result: ScanResult): string {
  return JSON.stringify(
    {
      generated_by: "ci-guardiao 1.0.0",
      scanned_at: result.scanned_at,
      repo_path: result.repo_path,
      files_scanned: result.files_scanned,
      score: result.score,
      grade: result.grade,
      findings: result.findings,
    },
    null,
    2,
  );
}

/** Baixa um texto como arquivo no navegador/webview. */
export function downloadText(filename: string, text: string, mime: string): void {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
