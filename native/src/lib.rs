use pyo3::prelude::*;

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c as u32 {
            0x0000..=0x001F | 0x007F..=0x009F | 0x061C | 0x200E | 0x200F
            | 0x202A..=0x202E | 0x2066..=0x2069 => ' ',
            _ => c,
        })
        .collect()
}

#[pyfunction]
fn strip_terminal_controls(text: &str) -> String {
    clean(text)
}

// Match Python str.lstrip() whitespace, including U+001C through U+001F.
// This candidate is not used by the production CSV exporter.
fn python_whitespace(c: char) -> bool {
    matches!(c as u32,
        0x0009..=0x000D | 0x001C..=0x0020 | 0x0085 | 0x00A0 | 0x1680
        | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
}

#[pyfunction]
fn spreadsheet_formula_risk(text: &str) -> bool {
    matches!(text.chars().next(), Some('\t' | '\r' | '\n'))
        || matches!(
            text.trim_start_matches(python_whitespace).chars().next(),
            Some('=' | '+' | '-' | '@')
        )
}

#[pymodule]
fn raveneye_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(strip_terminal_controls, m)?)?;
    m.add_function(wrap_pyfunction!(spreadsheet_formula_risk, m)?)?;
    Ok(())
}
