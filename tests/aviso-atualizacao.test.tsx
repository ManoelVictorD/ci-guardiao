import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AvisoAtualizacao from "../src/components/AvisoAtualizacao";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("aviso de atualizacao assinada (ESP-08)", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("sem versao nova, nao mostra nada", async () => {
    mockInvoke.mockResolvedValue(null);
    const { container } = render(<AvisoAtualizacao />);
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("verificar_atualizacao"));
    expect(container).toBeEmptyDOMElement();
  });

  it("com versao nova, mostra e instala so apos clique", async () => {
    mockInvoke.mockImplementation((cmd: string) =>
      Promise.resolve(cmd === "verificar_atualizacao" ? "2.0.0" : true),
    );
    render(<AvisoAtualizacao />);
    const botao = await screen.findByRole("button", { name: /Instalar e reiniciar/ });
    expect(screen.getByText(/Atualização 2\.0\.0 disponível/)).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("instalar_atualizacao");
    fireEvent.click(botao);
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("instalar_atualizacao"));
  });

  it("falha na consulta nao quebra a interface", async () => {
    mockInvoke.mockRejectedValue(new Error("sem rede"));
    const { container } = render(<AvisoAtualizacao />);
    await waitFor(() => expect(mockInvoke).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
