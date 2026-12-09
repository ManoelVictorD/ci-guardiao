export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  description: string;
  file: string;
  line: number;
  snippet: string;
  guidance: string;
  fixable: boolean;
  owasp: string;
  status: string;
}

export interface ScanResult {
  repo_path: string;
  files_scanned: string[];
  findings: Finding[];
  score: number;
  grade: string;
  scanned_at: string;
}

export interface FixOutcome {
  finding_id: string;
  applied: boolean;
  message: string;
}

export interface ScanHistoryEntry {
  path: string;
  score: number;
  grade: string;
  findings: number;
  at: string;
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Média",
  low: "Baixa",
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export function severityWeight(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 25;
    case "high":
      return 12;
    case "medium":
      return 6;
    case "low":
      return 3;
  }
}
