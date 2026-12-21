//! Draws the pairing QR code in a terminal (ADR 0063).
//!
//! Two rows of modules per line: each cell is an upper half block whose
//! foreground is the upper module and whose background is the lower one.
//! The background fills the whole cell, line spacing included, so no light
//! stripes cross the dark modules. The colors are pure black and white from
//! the 256-color palette, which terminal themes leave alone (the 16 basic
//! colors are often themed into grays). The border is the 4 modules the QR
//! standard asks for.

/// The 256-color palette's black and white.
const BLACK: u8 = 16;
const WHITE: u8 = 231;
const OFF: &str = "\x1b[0m";
/// Light modules around the code.
const QUIET: usize = 4;

/// The code as terminal lines; `rows` are strings of `1` (dark) and `0`.
pub fn draw(rows: &[String]) -> Vec<String> {
    let n = rows.len();
    let size = n + 2 * QUIET;
    let dark = |y: usize, x: usize| -> bool {
        y >= QUIET
            && x >= QUIET
            && y < QUIET + n
            && x < QUIET + n
            && rows[y - QUIET].as_bytes().get(x - QUIET) == Some(&b'1')
    };
    let color = |d: bool| if d { BLACK } else { WHITE };
    (0..size)
        .step_by(2)
        .map(|y| {
            let mut line = String::new();
            let mut last = None;
            for x in 0..size {
                let cell = (color(dark(y, x)), color(dark(y + 1, x)));
                if last != Some(cell) {
                    line.push_str(&format!("\x1b[38;5;{};48;5;{}m", cell.0, cell.1));
                    last = Some(cell);
                }
                line.push('▀');
            }
            line.push_str(OFF);
            line
        })
        .collect()
}

/// Lets the console show ANSI colors. Windows 10 and later support them,
/// but a classic console only after this is switched on; elsewhere there is
/// nothing to do. False when colors cannot be shown.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn enable_colors() -> bool {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleMode,
    };
    // SAFETY: GetStdHandle takes a constant and returns a handle owned by
    // the process (or null/invalid, which the mode calls then reject).
    let out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut mode = 0u32;
    // SAFETY: `mode` is a valid, writable u32 for the call's duration.
    if unsafe { GetConsoleMode(out, &raw mut mode) } == 0 {
        return false;
    }
    // SAFETY: plain value arguments; the handle came from GetStdHandle.
    unsafe { SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
}

#[cfg(not(windows))]
pub fn enable_colors() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads drawn lines back into rows of modules (`#` dark, `.` light).
    fn read_back(lines: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for line in lines {
            let (mut top, mut bottom) = (String::new(), String::new());
            let (mut fg, mut bg) = (0u8, 0u8);
            let mut rest = line.as_str();
            while !rest.is_empty() {
                if let Some(after) = rest.strip_prefix("\x1b[") {
                    let end = after.find('m').unwrap();
                    let codes: Vec<u8> = after[..end]
                        .split(';')
                        .map(|c| c.parse().unwrap())
                        .collect();
                    if codes.len() == 6 {
                        (fg, bg) = (codes[2], codes[5]);
                    }
                    rest = &after[end + 1..];
                } else {
                    let ch = rest.chars().next().unwrap();
                    assert_eq!(ch, '▀');
                    top.push(if fg == BLACK { '#' } else { '.' });
                    bottom.push(if bg == BLACK { '#' } else { '.' });
                    rest = &rest[ch.len_utf8()..];
                }
            }
            out.push(top);
            out.push(bottom);
        }
        out
    }

    #[test]
    fn modules_come_back_inside_a_white_border() {
        let rows = vec!["10".to_owned(), "01".to_owned()];
        let lines = draw(&rows);
        // 4 + 2 + 4 modules tall → 5 lines; 10 wide.
        assert_eq!(lines.len(), 5);
        let mut want = vec![".".repeat(10); 10];
        want[4] = "....#.....".to_owned();
        want[5] = ".....#....".to_owned();
        assert_eq!(read_back(&lines), want);
        assert!(lines.iter().all(|l| l.ends_with(OFF)));
    }

    #[test]
    fn an_odd_size_ends_with_a_half_line() {
        let rows = vec!["1".to_owned()];
        // 9 modules tall → 5 lines; the last one's lower half is border too.
        let back = read_back(&draw(&rows));
        assert_eq!(back.len(), 10);
        assert_eq!(back[4], "....#....");
        assert!(back[9].chars().all(|c| c == '.'));
    }
}
