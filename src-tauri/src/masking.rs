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
        Regex::new(r"sk-[A-Za-z0-9]{20,}").unwrap(),
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
    ]
});

/// Substitui valores com cara de segredo por `***`.
pub fn mask_secrets(text: &str) -> String {
    let mut out = text.to_string();
    for re in SECRET_PATTERNS.iter() {
        out = re.replace_all(&out, "***").into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mascara_token_do_github() {
        let masked = mask_secrets("token: ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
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
    fn texto_limpo_passa_intacto() {
        let text = "uses: actions/checkout@v5";
        assert_eq!(mask_secrets(text), text);
    }
}
