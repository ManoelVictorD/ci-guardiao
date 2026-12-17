import "@testing-library/jest-dom/vitest";

// Os testes rodam como o app desktop (invoke mockado): o marcador do Tauri
// precisa existir, senão o App mostra a orientação "abra o app desktop"
// (auditoria especializada 17/12/2026).
(window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
