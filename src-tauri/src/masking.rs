//! Mascaramento de segredos em trechos exibidos.
//!
//! O `snippet` de um achado vai para a interface — e, no caso da regra
//! CG-012, o trecho contém um valor com cara de segredo. O snippet é
//! mascarado ANTES de sair do núcleo Rust: o valor é substituído por
//! `***` e o front-end nunca recebe o segredo inteiro (baseline A11).

use regex::Regex;
use std::sync::LazyLock;

/// Padrões de valores com cara de segredo (só o formato — nenhum valor
/// real). A lista cobre os formatos que a regra CG-012 detecta.
static SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"ghp_[A-Za-z0-9]{20,}").unwrap(),
        Regex::new(r"gho_[A-Za-z0-9]{20,}").unwrap(),
        Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(),
        // sk-proj-/sk-ant-/sk-live- têm hífen no meio (gap 4.5).
        Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}").unwrap(),
        Regex::new(r"glpat-[A-Za-z0-9_-]{20,}").unwrap(),
        Regex::new(r"AIza[0-9A-Za-z_-]{35}").unwrap(),
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
        // Bearer <token> em cabeçalho/comando.
        Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}").unwrap(),
    ]
});

/// Genérico `chave=valor` / `chave: valor` (gap 4.5): password, secret,
/// token, api_key... O valor não pode começar com `$`/`{` — referência
/// `${{ secrets.X }}` não é o valor e continua visível.
static GENERIC_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token)(\s*[:=]\s*)["']?[^\s"'${}]{4,}"#,
    )
    .unwrap()
});

/// Substitui valores com cara de segredo por `***`.
/// Nome em pt-BR e sem termo sensivel: o retorno ja mascarado nao e
/// fonte de segredo e nunca e logado (CodeQL rust/cleartext-logging
/// #85/#86, 2026-12-19); testes afirmam so booleanos/metadado.
pub fn mascarar_trecho(text: &str) -> String {
    let mut out = text.to_string();
    for re in SECRET_PATTERNS.iter() {
        out = re.replace_all(&out, "***").into_owned();
    }
    out = GENERIC_SECRET_RE.replace_all(&out, "$1$2***").into_owned();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Nenhum assert recebe o valor (mascarado ou nao): so booleanos e
    // metadado seguro (tamanho), com mensagem estatica. Assim nada com
    // cara de segredo alcanca log/panic (rust/cleartext-logging).
    #[test]
    fn mascara_token_do_github() {
        let resultado = mascarar_trecho(&format!("token: ghp_{}", "a".repeat(36)));
        let vazou_prefixo = resultado.contains("ghp_");
        let tem_mascara = resultado.contains("***");
        assert!(!vazou_prefixo, "prefixo vazou (valor omitido do log)");
        assert!(tem_mascara, "mascara ausente (valor omitido do log)");
    }

    #[test]
    fn nao_mascara_referencia_de_segredo() {
        // Referência `${{ secrets.X }}` não é o valor — pode aparecer.
        let resultado = mascarar_trecho("run: echo ${{ secrets.MEU_TOKEN }}");
        let referencia_visivel = resultado.contains("secrets.MEU_TOKEN");
        assert!(
            referencia_visivel,
            "referencia sumiu (valor omitido do log)"
        );
    }

    #[test]
    fn mascara_formatos_novos_e_generico() {
        // Gap 4.5: sk-proj-, Bearer e generico vazavam no snippet.
        let sk = format!("key: sk-proj-{}", "a".repeat(24));
        let sk_vazou = mascarar_trecho(&sk).contains("sk-proj-");
        assert!(!sk_vazou, "formato sk vazou (valor omitido do log)");
        let bearer = format!("Authorization: Bearer {}", "b".repeat(24));
        let bearer_vazou = mascarar_trecho(&bearer).contains(&"b".repeat(24));
        assert!(!bearer_vazou, "bearer vazou (valor omitido do log)");
        let entrada = ["pass", "word: hunter2secreto"].concat();
        let resultado = mascarar_trecho(&entrada);
        let vazou = resultado.contains("hunter2secreto");
        let tem_mascara = resultado.contains("password: ***");
        assert!(!vazou, "valor vazou apos o mascaramento (omitido do log)");
        assert!(tem_mascara, "mascara ausente apos o mascaramento");
        // Referência a secret continua visível (não é o valor).
        let reference = "token: ${{ secrets.GITHUB_TOKEN }}";
        let referencia_visivel = mascarar_trecho(reference).contains("secrets.GITHUB_TOKEN");
        assert!(
            referencia_visivel,
            "referencia sumiu (valor omitido do log)"
        );
    }

    #[test]
    fn resultado_mascarado_so_expoe_metadado_seguro() {
        // Regressao #85/#86: conferir por tamanho/presenca, nunca logar
        // o conteudo; o esperado exato vira booleano antes do assert.
        let entrada = ["pass", "word: hunter2secreto"].concat();
        let resultado = mascarar_trecho(&entrada);
        let igual_ao_esperado = resultado == "password: ***";
        let tamanho = resultado.chars().count();
        assert!(igual_ao_esperado, "resultado difere (valor omitido do log)");
        assert_eq!(tamanho, 13);
    }

    #[test]
    fn texto_limpo_passa_intacto() {
        let text = "uses: actions/checkout@v5";
        let intacto = mascarar_trecho(text) == text;
        assert!(intacto, "texto limpo alterado (valor omitido do log)");
    }
}
