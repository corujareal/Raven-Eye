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

#[pymodule]
fn raveneye_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(strip_terminal_controls, m)?)?;
    Ok(())
}
