import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";

// Aviso de atualizacao assinada (ESP-08): consulta o comando Rust, que
// usa o plugin updater com verificacao de assinatura minisign. So
// aparece quando ha versao nova; instalar exige clique da pessoa.
// Fora do Tauri (demo no navegador) a consulta falha em silencio.
export default function AvisoAtualizacao() {
  const [versao, setVersao] = useState<string | null>(null);
  const [instalando, setInstalando] = useState(false);

  useEffect(() => {
    let ativo = true;
    Promise.resolve()
      .then(() => invoke<string | null>("verificar_atualizacao"))
      .then((v) => {
        if (ativo) setVersao(v);
      })
      .catch(() => {
        // Demo no navegador ou sem rede: sem aviso.
      });
    return () => {
      ativo = false;
    };
  }, []);

  if (!versao) return null;
  return (
    <div role="status" style={{ padding: "0.75rem 1rem", display: "flex", gap: "1rem", alignItems: "center" }}>
      <span>Atualização {versao} disponível, com assinatura verificada.</span>
      <button
        type="button"
        disabled={instalando}
        onClick={() => {
          setInstalando(true);
          Promise.resolve()
            .then(() => invoke<boolean>("instalar_atualizacao"))
            .catch(() => setInstalando(false));
        }}
      >
        {instalando ? "Instalando..." : "Instalar e reiniciar"}
      </button>
    </div>
  );
}
