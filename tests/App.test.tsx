import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";
import type { ScanResult } from "../src/lib/types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const SCAN: ScanResult = {
  repo_path: "/tmp/repo-exemplo",
  files_scanned: [".github/workflows/ci.yml"],
  findings: [
    {
      id: "CG-001@.github/workflows/ci.yml:9",
      rule_id: "CG-001",
      title: "Action sem pin de SHA",
      severity: "critical",
      description: "A action é referenciada por tag.",
      file: ".github/workflows/ci.yml",
      line: 9,
      snippet: "uses: actions/checkout@v5",
      guidance: "Fixe o SHA.",
      fixable: true,
      owasp: "A03 — Falhas na cadeia de suprimentos",
      status: "open",
    },
  ],
  score: 75,
  grade: "B",
  scanned_at: "2026-12-09T02:00:00Z",
};

describe("App", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    localStorage.clear();
  });

  it("renderiza o título e o botão de exemplo", () => {
    render(<App />);
    expect(screen.getByText("CI Guardião")).toBeInTheDocument();
    expect(screen.getByText(/Carregar exemplo vulnerável/)).toBeInTheDocument();
  });

  it("escaneia a pasta informada e mostra nota e achados", async () => {
    mockInvoke.mockResolvedValueOnce(SCAN);
    render(<App />);
    fireEvent.change(screen.getByLabelText("Pasta do repositório"), {
      target: { value: "/tmp/repo-exemplo" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Escanear" }));
    await waitFor(() => {
      expect(screen.getByText("75/100")).toBeInTheDocument();
    });
    expect(screen.getByText(/Action sem pin de SHA/)).toBeInTheDocument();
    expect(mockInvoke).toHaveBeenCalledWith("scan_repo", { path: "/tmp/repo-exemplo" });
  });

  it("mostra erro quando a varredura falha", async () => {
    mockInvoke.mockRejectedValueOnce(new Error("pasta não existe"));
    render(<App />);
    fireEvent.change(screen.getByLabelText("Pasta do repositório"), {
      target: { value: "/tmp/inexistente" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Escanear" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/Falha na varredura/);
    });
  });

  it("botão Escanear fica desabilitado sem pasta", () => {
    render(<App />);
    expect(screen.getByRole("button", { name: "Escanear" })).toBeDisabled();
  });
});
