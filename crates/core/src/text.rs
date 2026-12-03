//! Rules for peer- and server-chosen text that every client shares.

/// True for characters that override, embed, isolate or mark text
/// direction (ALM, LRM, RLM, LRE..RLO, LRI..PDI). They are Unicode format
/// characters, not controls, so `char::is_control` misses them, and one
/// of them can make a name or file name read as something else: "bob" +
/// U+202E + "fdp.exe" shows as "bobexe.pdf". Clients show them escaped and
/// the server refuses them in names.
pub fn is_direction_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_controls_are_recognized_and_ordinary_text_is_not() {
        for c in ['\u{202e}', '\u{2066}', '\u{200f}', '\u{061c}'] {
            assert!(is_direction_control(c), "{c:?}");
        }
        assert!(
            "héllo, 世界 👋 שלום"
                .chars()
                .all(|c| !is_direction_control(c))
        );
    }
}
