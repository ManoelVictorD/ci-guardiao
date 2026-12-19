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
pub fn mask_secrets(text: &str) -> String {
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

    #[test]
    fn mascara_token_do_github() {
        let masked = mask_secrets(&format!("token: ghp_{}", "a".repeat(36)));
        assert!(!masked.contains("ghp_"));
        assert!(masked.contains("***"));
    }

    #[test]
    fn nao_mascara_referencia_de_segredo() {
        // Referência `${{ secrets.X }}` não é o valor — pode aparecer.
        let masked = mask_secrets("run: echo ${{ secrets.MEU_TOKEN }}");
        assert!(masked.contains("secrets.MEU_TOKEN"));
    }

    #[test]
    fn mascara_formatos_novos_e_generico() {
        // Gap 4.5: sk-proj-, Bearer e password= vazavam no snippet.
        let sk = format!("key: sk-proj-{}", "a".repeat(24));
        assert!(!mask_secrets(&sk).contains("sk-proj-"));
        let bearer = format!("Authorization: Bearer {}", "b".repeat(24));
        assert!(!mask_secrets(&bearer).contains(&"b".repeat(24)));
        let pwd = "password: hunter2secreto";
        let masked = mask_secrets(pwd);
        assert!(!masked.contains("hunter2secreto"), "segredo vazou após o mascaramento");
        assert!(masked.contains("password: ***"), "máscara ausente após o mascaramento");
        // Referência a secret continua visível (não é o valor).
        let reference = "token: ${{ secrets.GITHUB_TOKEN }}";
        assert!(mask_secrets(reference).contains("secrets.GITHUB_TOKEN"));
    }

    #[test]
    fn texto_limpo_passa_intacto() {
        let text = "uses: actions/checkout@v5";
        assert_eq!(mask_secrets(text), text);
    }
}
