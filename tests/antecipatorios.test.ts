// Testes antecipatórios (A109): combinatorial + golden.
import { describe, expect, it } from "vitest";
import { buildMarkdownReport, countsBySeverity, filterFindings } from "../src/lib/report";
import type { Finding, ScanResult, Severity } from "../src/lib/types";

const f = (severity: Severity): Finding => ({
  id: "1", rule_id: "r1", title: "t", severity, description: "d",
  file: "ci.yml", line: 1, snippet: "", guidance: "g", fixable: false,
  owasp: "", status: "open",
});

describe("antecipatorios: combinatorial de severidades", () => {
  it("countsBySeverity soma o total para toda combinação", () => {
    const sevs: Severity[] = ["critical", "high", "medium", "low"];
    for (let mask = 0; mask < 16; mask += 1) {
      const findings = sevs.filter((_, i) => mask & (1 << i)).map((s) => f(s));
      const counts = countsBySeverity(findings);
      expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBe(findings.length);
      expect(filterFindings(findings, null).length).toBe(findings.length);
    }
  });
});

describe("antecipatorios: golden do relatório", () => {
  it("markdown de varredura vazia é estável (golden)", () => {
    const result: ScanResult = { repo_path: "/tmp/x", files_scanned: [], findings: [], score: 100, grade: "A", scanned_at: "2026-12-17" };
    const md = buildMarkdownReport(result);
    expect(md).toContain("CI Guardião");
    expect(buildMarkdownReport(result)).toBe(md);
  });
});
