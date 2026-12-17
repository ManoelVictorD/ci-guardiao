import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

/**
 * Estados de interface (A95): carregando (loading) durante a varredura,
 * vazio (empty) antes de qualquer varredura e erro (error) com
 * recuperação — App real com invoke do Tauri mockado.
 */
describe("estados de interface", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    localStorage.clear();
  });

  it("vazio: nenhuma varredura ainda orienta carregar o exemplo", () => {
    render(<App />);
    expect(screen.getByText(/Nenhuma varredura ainda/)).toBeInTheDocument();
  });

  it("carregando: status aria-busy enquanto a varredura não volta", async () => {
    let resolver: (v: unknown) => void = () => undefined;
    mockInvoke.mockImplementationOnce(
      () => new Promise((resolve) => { resolver = resolve; }),
    );
    render(<App />);
    fireEvent.change(screen.getByLabelText("Pasta do repositório"), {
      target: { value: "/tmp/repo-exemplo" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Escanear" }));
    const status = await screen.findByRole("status");
    expect(status).toHaveAttribute("aria-busy", "true");
    expect(status).toHaveTextContent(/Carregando a varredura/);
    resolver({
      repo_path: "/tmp/repo-exemplo",
      files_scanned: [".github/workflows/ci.yml"],
      findings: [],
      score: 100,
      grade: "A",
      scanned_at: "2026-12-17T12:00:00Z",
    });
    await waitFor(() => {
      expect(screen.queryByText(/Carregando a varredura/)).not.toBeInTheDocument();
    });
    expect(screen.getAllByText(/Nenhum achado/).length).toBeGreaterThan(0);
  });

  it("erro: falha na varredura mostra alerta e permite tentar de novo", async () => {
    mockInvoke.mockRejectedValueOnce(new Error("pasta não existe"));
    render(<App />);
    fireEvent.change(screen.getByLabelText("Pasta do repositório"), {
      target: { value: "/tmp/inexistente" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Escanear" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Escanear" })).not.toBeDisabled();
  });
});
