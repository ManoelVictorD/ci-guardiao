import { describe, expect, it } from "vitest";
import { buildJsonReport, buildMarkdownReport, countsBySeverity, filterFindings } from "../src/lib/report";
import type { Finding, ScanResult } from "../src/lib/types";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "CG-001@ci.yml:3",
    rule_id: "CG-001",
    title: "Action sem pin de SHA",
    severity: "critical",
    description: "A action é referenciada por tag.",
    file: ".github/workflows/ci.yml",
    line: 3,
    snippet: "uses: actions/checkout@v5",
    guidance: "Fixe o SHA.",
    fixable: true,
    owasp: "A03 — Falhas na cadeia de suprimentos",
    status: "open",
    ...overrides,
  };
}

function result(findings: Finding[]): ScanResult {
  return {
    repo_path: "/tmp/repo",
    files_scanned: [".github/workflows/ci.yml"],
    findings,
    score: 75,
    grade: "B",
    scanned_at: "2026-12-09T02:00:00Z",
  };
}

describe("countsBySeverity", () => {
  it("conta achados por severidade", () => {
    const counts = countsBySeverity([
      finding(),
      finding({ id: "CG-003@ci.yml:2", rule_id: "CG-003", severity: "high" }),
      finding({ id: "CG-010@ci.yml:5", rule_id: "CG-010", severity: "medium" }),
    ]);
    expect(counts).toEqual({ critical: 1, high: 1, medium: 1, low: 0 });
  });
});

describe("filterFindings", () => {
  it("null devolve todas; severidade filtra", () => {
    const list = [finding(), finding({ id: "x", severity: "low" })];
    expect(filterFindings(list, null)).toHaveLength(2);
    expect(filterFindings(list, "low")).toHaveLength(1);
    expect(filterFindings(list, "medium")).toHaveLength(0);
  });
});

describe("buildMarkdownReport", () => {
  it("inclui nota, contagens e cada achado com trecho e orientação", () => {
    const md = buildMarkdownReport(result([finding()]));
    expect(md).toContain("75/100");
    expect(md).toContain("conceito B");
    expect(md).toContain("CG-001 — Action sem pin de SHA");
    expect(md).toContain("uses: actions/checkout@v5");
    expect(md).toContain("Fixe o SHA.");
    expect(md).toContain("A03");
  });

  it("relatório vazio diz que não há achados", () => {
    const md = buildMarkdownReport(result([]));
    expect(md).toContain("Nenhum achado");
    expect(md).toContain("100");
  });
});

describe("buildJsonReport", () => {
  it("é JSON válido com os campos do resultado", () => {
    const parsed = JSON.parse(buildJsonReport(result([finding()])));
    expect(parsed.generated_by).toContain("ci-guardiao");
    expect(parsed.score).toBe(75);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].rule_id).toBe("CG-001");
  });
});

describe("auditoria 12/12 passadas 3/4 — cerca do Markdown (gap 4.5)", () => {
  it("snippet com ``` não quebra a cerca do relatório", () => {
    const md = buildMarkdownReport(
      result([finding({ snippet: "run: echo ```\nmalicioso" })]),
    );
    expect(md).toContain("````yaml");
    expect(md).toContain("\n````\n");
  });
});
