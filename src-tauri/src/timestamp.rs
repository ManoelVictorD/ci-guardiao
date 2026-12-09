//! Carimbo de data/hora UTC em RFC 3339 usando só a biblioteca padrão.
//!
//! O `chrono` foi removido como dependência em 2026-12-09: o RustSec
//! passou a marcá-lo como sem manutenção (RUSTSEC-2026-0543, aviso
//! informativo) e o único uso aqui era este carimbo. A conversão
//! dias → data civil usa o algoritmo de Howard Hinnant (domínio público),
//! o mesmo usado por `chrono` e `time` por baixo dos panos.

use std::time::{SystemTime, UNIX_EPOCH};

/// Converte dias desde 1970-01-01 em (ano, mês, dia) — algoritmo civil
/// de Hinnant, exato para qualquer data do calendário gregoriano.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Agora, em UTC, no formato `2026-12-09T06:00:00Z`.
pub fn now_rfc3339_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format_epoch(secs: i64) -> String {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    #[test]
    fn epoca_zero_e_datas_conhecidas() {
        assert_eq!(format_epoch(0), "1970-01-01T00:00:00Z");
        // 2026-12-09T00:00:00Z (data da criação deste projeto).
        assert_eq!(format_epoch(1_796_774_400), "2026-12-09T00:00:00Z");
        // Ano bissexto: 2024-02-29T12:34:56Z.
        assert_eq!(format_epoch(1_709_210_096), "2024-02-29T12:34:56Z");
        // Virada de ano: 1999-12-31T23:59:59Z.
        assert_eq!(format_epoch(946_684_799), "1999-12-31T23:59:59Z");
    }

    #[test]
    fn agora_tem_formato_rfc3339() {
        let s = now_rfc3339_utc();
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], "T");
    }
}
