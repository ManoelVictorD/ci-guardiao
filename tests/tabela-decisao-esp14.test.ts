// ESP-14 (ISTQB 4.2.3, 2026-12-25): tabela de decisão de filterFindings
// e countsBySeverity. Condições: filtro ausente, filtro com achado
// correspondente, filtro sem correspondente e contagem por severidade.
// Cobertura medida: 8/8 colunas viáveis executadas abaixo.
import { describe, expect, it } from "vitest";
import {
  buildMarkdownReport,
  countsBySeverity,
  filterFindings,
} from "../src/lib/report";
import type { Finding, ScanResult, Severity } from "../src/lib/types";

function achado(severity: Severity, id: string): Finding {
  return {
    id,
    rule_id: `regra-${id}`,
    title: `Achado ${id}`,
    severity,
    description: "Descrição do achado de teste.",
    file: ".github/workflows/ci.yml",
    line: 10,
    snippet: "",
    guidance: "Como corrigir o achado de teste.",
    fixable: false,
    owasp: "A05:2025",
    status: "open",
  };
}

const achados = [
  achado("critical", "1"),
  achado("high", "2"),
  achado("high", "3"),
  achado("low", "4"),
];

describe("tabela de decisão do relatório (ESP-14)", () => {
  it("coluna 1: sem filtro devolve todos os achados", () => {
    expect(filterFindings(achados, null)).toHaveLength(4);
  });

  it("coluna 2: filtro crítico devolve só o crítico", () => {
    expect(filterFindings(achados, "critical").map((f) => f.id)).toEqual(["1"]);
  });

  it("coluna 3: filtro alto devolve os dois altos", () => {
    expect(filterFindings(achados, "high").map((f) => f.id)).toEqual(["2", "3"]);
  });

  it("coluna 4: filtro sem correspondente devolve vazio", () => {
    expect(filterFindings(achados, "medium")).toEqual([]);
  });

  it("coluna 5: contagem mista por severidade", () => {
    expect(countsBySeverity(achados)).toEqual({
      critical: 1, high: 2, medium: 0, low: 1,
    });
  });

  it("coluna 6: contagem de lista vazia é toda zero", () => {
    expect(countsBySeverity([])).toEqual({
      critical: 0, high: 0, medium: 0, low: 0,
    });
  });

  it("coluna 7: relatório sem achados diz que passou em tudo", () => {
    const resultado: ScanResult = {
      repo_path: "/tmp/repo",
      files_scanned: ["ci.yml"],
      findings: [],
      score: 100,
      grade: "A",
      scanned_at: "2026-12-25T13:30:00Z",
    };
    expect(buildMarkdownReport(resultado)).toContain("Nenhum achado");
  });

  it("coluna 8: relatório com achados agrupa por severidade", () => {
    const resultado: ScanResult = {
      repo_path: "/tmp/repo",
      files_scanned: ["ci.yml"],
      findings: achados,
      score: 40,
      grade: "D",
      scanned_at: "2026-12-25T13:30:00Z",
    };
    const relatorio = buildMarkdownReport(resultado);
    expect(relatorio).toContain("Crítica (1)");
    expect(relatorio).toContain("Alta (2)");
    expect(relatorio).not.toContain("Média (");
  });
});
