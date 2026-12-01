//! Turning the input events a Rex client sends into the bytes a terminal writes
//! to its program.
//!
//! The event shapes come from the Rex host protocol (`block.event`, and the
//! `key` object that `client.key` documents in full) as the lab server reports
//! it: `0.1.0-preview.25`, API revision 24. The bytes are not guesses either:
//! a real Rex terminal block in the lab encoded each event into a PTY that read
//! its own input back, and the expectations in this file's tests are those
//! measured bytes.
//!
//! Two rules matter for safety. The encoder never logs a key, a text or a byte
//! it produced: a typed password is a key event like any other. And it is the
//! bridge that decides what a key means, from what the program asked for
//! ([`TerminalModes`]), exactly as the terminal block that would normally
//! receive these events does.

use serde_json::Value;

use crate::modes::{MouseEncoding, MouseTracking, TerminalModes};

/// The modifiers a key event reports, as the nine names the schema allows.
///
/// The lock names and the `_side` names never change the encoding; they are
/// parsed so a client that sends them is not refused, and dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mods {
    shift: bool,
    ctrl: bool,
    alt: bool,
    super_key: bool,
}

impl Mods {
    /// Read a `mods` or `consumed_mods` string, such as `ctrl+shift`.
    ///
    /// An empty string means none. A name the schema does not list is an
    /// error, because it would silently turn a key into another key.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut mods = Self::default();
        if text.is_empty() {
            return Ok(mods);
        }
        for name in text.split('+') {
            match name {
                "shift" | "shift_side" => mods.shift = true,
                "ctrl" | "ctrl_side" => mods.ctrl = true,
                "alt" | "alt_side" => mods.alt = true,
                "super" | "super_side" => mods.super_key = true,
                "caps_lock" | "num_lock" => {}
                other => {
                    return Err(format!(
                        "{other} is not a modifier; the names are shift, ctrl, alt, super, \
                         caps_lock, num_lock and the four _side names"
                    ))
                }
            }
        }
        Ok(mods)
    }

    pub fn shift(&self) -> bool {
        self.shift
    }

    pub fn ctrl(&self) -> bool {
        self.ctrl
    }

    pub fn alt(&self) -> bool {
        self.alt
    }

    pub fn super_key(&self) -> bool {
        self.super_key
    }

    /// Whether any modifier that changes an escape sequence is held.
    fn any(&self) -> bool {
        self.shift || self.ctrl || self.alt || self.super_key
    }

    /// Whether the key carries a modifier that a cursor-key sequence reports
    /// as a parameter. Alt is one of them here, unlike in the text path, where
    /// it becomes a leading ESC.
    fn parameter(&self) -> u8 {
        1 + u8::from(self.shift)
            + 2 * u8::from(self.alt)
            + 4 * u8::from(self.ctrl)
            + 8 * u8::from(self.super_key)
    }
}

/// What happened to the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Press,
    Repeat,
    Release,
}

impl Action {
    fn parse(text: &str) -> Result<Self, String> {
        match text {
            "press" => Ok(Self::Press),
            "repeat" => Ok(Self::Repeat),
            "release" => Ok(Self::Release),
            other => Err(format!(
                "{other} is not a key action; the actions are press, repeat and release"
            )),
        }
    }
}

/// One key event as the keyboard reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEvent {
    /// The physical key, named as in the schema, such as `key_a` or `arrow_up`.
    pub key: String,
    pub mods: Mods,
    /// The text the key typed, empty for a key that types nothing.
    pub text: String,
    /// The character the key types without shift, which is what a control key
    /// is computed from, so it follows the keyboard layout.
    pub unshifted: Option<char>,
    pub action: Action,
    pub composing: bool,
}

impl KeyEvent {
    /// Read the payload of a `key` event.
    ///
    /// Every field but `key` may be left out and then means its empty value,
    /// which is what the server's own decoder does for a block event; `mods`
    /// and `action` are checked against their allowed names when present.
    pub fn parse(payload: &Value) -> Result<Self, String> {
        let key = payload
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| "a key event needs its key".to_string())?;
        let mods = payload.get("mods").and_then(Value::as_str).unwrap_or("");
        let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
        let action = payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("press");
        let composing = payload
            .get("composing")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // A code point is reported as an integer; anything that is not a
        // character (0, or a value out of range) means "none".
        let unshifted = payload
            .get("unshifted_codepoint")
            .and_then(Value::as_i64)
            .and_then(|code| u32::try_from(code).ok())
            .and_then(char::from_u32);
        Ok(Self {
            key: key.to_string(),
            mods: Mods::parse(mods)?,
            text: text.to_string(),
            unshifted,
            action: Action::parse(action)?,
            composing,
        })
    }
}

/// The characters a control modifier turns into a control byte.
///
/// The table is the one a terminal uses, restricted to the cases a measured key
/// event produced a byte for: `ctrl+i`, `ctrl+m`, `ctrl+[` and `ctrl+-` write
/// nothing, because they would be tab, carriage return, ESC and carriage return
/// again, and a key event must not invent a sequence the program did not get
/// from the keyboard.
fn control_byte(codepoint: char) -> Option<u8> {
    match codepoint {
        // A letter, which is its position in the alphabet. `i` would be a tab
        // and `m` a carriage return, and neither is encoded.
        'a'..='z' => {
            let byte = codepoint as u8 & 0x1f;
            (!matches!(byte, 0x09 | 0x0d)).then_some(byte)
        }
        ' ' | '2' | '@' => Some(0x00),
        '6' | '^' => Some(0x1e),
        '\\' => Some(0x1c),
        ']' => Some(0x1d),
        _ => None,
    }
}

/// The escape sequence of a cursor key, home or end.
///
/// Without a modifier the program's cursor-key mode decides between the CSI and
/// the SS3 form; with one, the sequence always carries the modifier as a
/// parameter and the mode does not matter, which is what the reference encoder
/// does.
fn cursor(final_byte: char, mods: Mods, modes: &TerminalModes) -> Vec<u8> {
    if mods.any() {
        return format!("\x1b[1;{}{final_byte}", mods.parameter()).into_bytes();
    }
    if modes.cursor_keys {
        return format!("\x1bO{final_byte}").into_bytes();
    }
    format!("\x1b[{final_byte}").into_bytes()
}

/// The escape sequence of a key that a tilde code names, such as `insert`.
fn tilde(number: u16, mods: Mods) -> Vec<u8> {
    if mods.any() {
        format!("\x1b[{number};{}~", mods.parameter()).into_bytes()
    } else {
        format!("\x1b[{number}~").into_bytes()
    }
}

/// The escape sequence of a function key.
fn function(number: u16, final_byte: Option<char>, mods: Mods) -> Vec<u8> {
    match final_byte {
        // F1 to F4: SS3 without a modifier, a CSI with one.
        Some(final_byte) => {
            if mods.any() {
                format!("\x1b[1;{}{final_byte}", mods.parameter()).into_bytes()
            } else {
                format!("\x1bO{final_byte}").into_bytes()
            }
        }
        None => tilde(number, mods),
    }
}

/// The `CSI 27 ; modifier ; code ~` form a terminal uses for a modified key
/// that has no sequence of its own, such as ctrl+enter.
fn extended(code: u16, mods: Mods) -> Vec<u8> {
    format!("\x1b[27;{};{code}~", mods.parameter()).into_bytes()
}

/// The character a key types, which is the event's text, or the unshifted code
/// point when a client left the text out.
fn typed(event: &KeyEvent) -> Option<char> {
    if let Some(character) = event.text.chars().next() {
        return Some(character);
    }
    event.unshifted
}

/// Encode one key event into the bytes the program receives.
pub fn encode(event: &KeyEvent, modes: &TerminalModes) -> Vec<u8> {
    // A released key wrote nothing when it was pressed too; the terminal block
    // ignores it, and so does the bridge.
    if event.action == Action::Release {
        return Vec::new();
    }

    // A key that only names a character: what it types is what goes in, and a
    // control or alt modifier still applies to it.
    let named = match event.key.as_str() {
        "enter" | "numpad_enter" => Some('\r'),
        "tab" => Some('\t'),
        "backspace" => Some('\u{7f}'),
        "escape" => Some('\x1b'),
        "space" => Some(' '),
        "numpad_0" | "numpad_insert" => Some('0'),
        "numpad_1" | "numpad_end" => Some('1'),
        "numpad_2" | "numpad_down" => Some('2'),
        "numpad_3" | "numpad_page_down" => Some('3'),
        "numpad_4" | "numpad_left" => Some('4'),
        "numpad_5" => Some('5'),
        "numpad_6" | "numpad_right" => Some('6'),
        "numpad_7" | "numpad_home" => Some('7'),
        "numpad_8" | "numpad_up" => Some('8'),
        "numpad_9" | "numpad_page_up" => Some('9'),
        "numpad_add" => Some('+'),
        "numpad_subtract" => Some('-'),
        "numpad_multiply" => Some('*'),
        "numpad_divide" => Some('/'),
        "numpad_decimal" | "numpad_comma" => Some('.'),
        "numpad_equal" => Some('='),
        _ => None,
    };
    if let Some(character) = named {
        // The four keys that are also control characters, such as Enter or
        // Tab, have their own sequences when a modifier is held.
        if matches!(character, '\r' | '\t' | '\u{7f}' | '\x1b') {
            return encode_control_key(character, event);
        }
        return encode_character(character, event);
    }

    // Keys whose sequence depends on which key it is and on the modifiers.
    match event.key.as_str() {
        "arrow_up" => return cursor('A', event.mods, modes),
        "arrow_down" => return cursor('B', event.mods, modes),
        "arrow_right" => return cursor('C', event.mods, modes),
        "arrow_left" => return cursor('D', event.mods, modes),
        "home" => return cursor('H', event.mods, modes),
        "end" => return cursor('F', event.mods, modes),
        "insert" => return tilde(2, event.mods),
        "delete" => return tilde(3, event.mods),
        "page_up" => return tilde(5, event.mods),
        "page_down" => return tilde(6, event.mods),
        "f1" => return function(0, Some('P'), event.mods),
        "f2" => return function(0, Some('Q'), event.mods),
        "f3" => return function(0, Some('R'), event.mods),
        "f4" => return function(0, Some('S'), event.mods),
        "f5" => return function(15, None, event.mods),
        "f6" => return function(17, None, event.mods),
        "f7" => return function(18, None, event.mods),
        "f8" => return function(19, None, event.mods),
        "f9" => return function(20, None, event.mods),
        "f10" => return function(21, None, event.mods),
        "f11" => return function(23, None, event.mods),
        "f12" => return function(24, None, event.mods),
        "f13" => return function(25, None, event.mods),
        "f14" => return function(26, None, event.mods),
        "f15" => return function(28, None, event.mods),
        "f16" => return function(29, None, event.mods),
        "f17" => return function(31, None, event.mods),
        "f18" => return function(32, None, event.mods),
        "f19" => return function(33, None, event.mods),
        "f20" => return function(34, None, event.mods),
        "f21" => return function(42, None, event.mods),
        "f22" => return function(43, None, event.mods),
        "f23" => return function(44, None, event.mods),
        "f24" => return function(45, None, event.mods),
        _ => {}
    }

    // Everything else types its text, and a control modifier turns that text
    // into a control byte. A text of more than one character is a composition
    // result, and it goes in whole.
    if !event.mods.ctrl() && !event.mods.alt() && event.text.chars().count() > 1 {
        return event.text.clone().into_bytes();
    }
    match typed(event) {
        Some(character) => encode_character(character, event),
        None => Vec::new(),
    }
}

/// Encode Enter, Tab, Backspace or Escape, which a modifier turns into a
/// sequence of their own instead of a control byte.
///
/// The measured reference: a plain key is its byte, Alt prefixes an escape,
/// shift+Tab is the backtab sequence, and a control, shift or super modifier on
/// Enter gives the `CSI 27 ; modifier ; code ~` form.
fn encode_control_key(character: char, event: &KeyEvent) -> Vec<u8> {
    let code = match character {
        '\r' => 13,
        '\t' => 9,
        '\u{7f}' => 127,
        _ => 27,
    };
    let plain_text_modifiers = !event.mods.ctrl() && !event.mods.alt() && !event.mods.super_key();
    // Shift alone keeps Tab's backtab sequence, which the reference uses too.
    if character == '\t' && event.mods.shift() && plain_text_modifiers {
        return b"\x1b[Z".to_vec();
    }
    // Ctrl+Backspace is the word-erase byte every shell knows, not a sequence.
    if character == '\u{7f}' && event.mods.ctrl() {
        let mut bytes = Vec::new();
        if event.mods.alt() {
            bytes.push(0x1b);
        }
        bytes.push(0x08);
        return bytes;
    }
    if event.mods.ctrl() || event.mods.super_key() || (event.mods.shift() && character == '\r') {
        return extended(code, event.mods);
    }
    if event.mods.alt() {
        let mut bytes = b"\x1b".to_vec();
        bytes.extend_from_slice(character.to_string().as_bytes());
        return bytes;
    }
    character.to_string().into_bytes()
}

/// Encode the character a key types, with the modifiers that apply to it.
fn encode_character(character: char, event: &KeyEvent) -> Vec<u8> {
    // Shift alone is part of the text the client reported, and so is super
    // (Command on a Mac) when no other modifier is held.
    if !event.mods.ctrl() && !event.mods.alt() {
        return character.to_string().into_bytes();
    }
    if event.mods.ctrl() && event.mods.alt() {
        let mut bytes = b"\x1b".to_vec();
        if let Some(byte) = control_byte(control_source(character, event)) {
            bytes.push(byte);
        }
        return bytes;
    }
    if event.mods.ctrl() {
        return control_byte(control_source(character, event))
            .map(|byte| vec![byte])
            .unwrap_or_default();
    }
    if event.mods.alt() {
        let mut bytes = b"\x1b".to_vec();
        bytes.extend_from_slice(character.to_string().as_bytes());
        return bytes;
    }
    character.to_string().into_bytes()
}

/// The character a control modifier is computed from: the unshifted code point
/// the client reported, so a control key follows the keyboard layout, or the
/// typed character when it reported none.
fn control_source(character: char, event: &KeyEvent) -> char {
    event.unshifted.unwrap_or(character)
}

/// Encode a paste event: the bracketed-paste markers when the program asked for
/// them, and a bare newline turned into a carriage return when it did not.
pub fn paste(text: &str, modes: &TerminalModes) -> Vec<u8> {
    if modes.bracketed_paste {
        let mut bytes = b"\x1b[200~".to_vec();
        bytes.extend_from_slice(text.as_bytes());
        bytes.extend_from_slice(b"\x1b[201~");
        return bytes;
    }
    let mut bytes = Vec::with_capacity(text.len());
    for byte in text.as_bytes() {
        if *byte == b'\n' {
            bytes.push(b'\r');
        } else {
            bytes.push(*byte);
        }
    }
    bytes
}

/// Encode a mouse event, but only when the program asked for mouse reporting.
///
/// A program that did not turn mouse reporting on receives nothing, which is
/// what a terminal does: the click belongs to the client's own selection then.
pub fn mouse(payload: &Value, modes: &TerminalModes) -> Result<Vec<u8>, String> {
    let tracking = modes.mouse;
    if tracking == MouseTracking::Off {
        return Ok(Vec::new());
    }
    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("motion");
    let x = payload
        .get("x")
        .and_then(Value::as_i64)
        .ok_or_else(|| "a mouse event needs its x".to_string())?;
    let y = payload
        .get("y")
        .and_then(Value::as_i64)
        .ok_or_else(|| "a mouse event needs its y".to_string())?;
    let mods = payload.get("mods").and_then(Value::as_str).unwrap_or("");
    let mods = Mods::parse(mods)?;

    let mut button: i64 = match action {
        "press" => match payload.get("button").and_then(Value::as_str) {
            Some("left") | None => 0,
            Some("middle") => 1,
            Some("right") => 2,
            Some("wheel_up") => 65,
            Some("wheel_down") => 64,
            Some(other) => return Err(format!("{other} is not a mouse button")),
        },
        "release" => 0,
        "motion" => {
            // A drag reports the buttons that are held, and only a tracking
            // mode that asks for motion may see one.
            if tracking == MouseTracking::Button {
                return Ok(Vec::new());
            }
            let held = payload.get("buttons").and_then(Value::as_object);
            let mut code = 0;
            let mut any = false;
            if let Some(held) = held {
                for (name, down) in held {
                    if !down.as_bool().unwrap_or(false) {
                        continue;
                    }
                    any = true;
                    code += match name.as_str() {
                        "left" => 0,
                        "middle" => 1,
                        "right" => 2,
                        other => return Err(format!("{other} is not a mouse button")),
                    };
                }
            }
            if !any {
                return Ok(Vec::new());
            }
            32 + code
        }
        other => return Err(format!("{other} is not a mouse action")),
    };
    // The modifier bits of a mouse report: shift 4, alt 8, ctrl 16.
    if mods.shift() {
        button += 4;
    }
    if mods.alt() {
        button += 8;
    }
    if mods.ctrl() {
        button += 16;
    }
    let column = x + 1;
    let row = y + 1;
    match modes.mouse_encoding {
        MouseEncoding::Sgr | MouseEncoding::SgrPixels => {
            let final_byte = if action == "release" { 'm' } else { 'M' };
            Ok(format!("\x1b[<{button};{column};{row}{final_byte}").into_bytes())
        }
        MouseEncoding::Urxvt => {
            Ok(format!("\x1b[{};{};{}M", button + 32, column, row).into_bytes())
        }
        MouseEncoding::X10 | MouseEncoding::Utf8 => {
            let mut bytes = b"\x1b[M".to_vec();
            let code = if action == "release" { 3 } else { button };
            bytes.push(u8::try_from(code + 32).unwrap_or(0));
            bytes.push(u8::try_from(column + 32).unwrap_or(0));
            bytes.push(u8::try_from(row + 32).unwrap_or(0));
            Ok(bytes)
        }
    }
}

/// Encode a wheel event, but only when the program asked for mouse reporting.
///
/// A wheel is a button press in the terminal protocol, and which way is which
/// is not the obvious one: the reference encoder reports a positive vertical
/// delta as button 65 and a negative one as 64. Only a vertical wheel is
/// encoded; a horizontal one writes nothing, which is what the reference did.
pub fn wheel(payload: &Value, modes: &TerminalModes) -> Result<Vec<u8>, String> {
    if modes.mouse == MouseTracking::Off {
        return Ok(Vec::new());
    }
    let delta_y = payload
        .get("delta_y")
        .and_then(Value::as_f64)
        .ok_or_else(|| "a wheel event needs its delta_y".to_string())?;
    if delta_y == 0.0 {
        return Ok(Vec::new());
    }
    let mut event = payload.clone();
    if let Some(fields) = event.as_object_mut() {
        fields.insert("action".to_string(), Value::String("press".to_string()));
        fields.insert(
            "button".to_string(),
            Value::String(
                if delta_y > 0.0 {
                    "wheel_up"
                } else {
                    "wheel_down"
                }
                .to_string(),
            ),
        );
    }
    mouse(&event, modes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(key: &str, mods: &str, text: &str, unshifted: Option<char>) -> KeyEvent {
        KeyEvent {
            key: key.to_string(),
            mods: Mods::parse(mods).expect("mods"),
            text: text.to_string(),
            unshifted,
            action: Action::Press,
            composing: false,
        }
    }

    fn plain(key: &str) -> KeyEvent {
        event(key, "", "", None)
    }

    fn bytes(event: &KeyEvent, modes: &TerminalModes) -> Vec<u8> {
        encode(event, modes)
    }

    fn text(event: &KeyEvent, modes: &TerminalModes) -> String {
        String::from_utf8_lossy(&encode(event, modes)).into_owned()
    }

    /// Every expectation below is a byte sequence a real Rex terminal block
    /// wrote into a lab PTY for the same event.
    #[test]
    fn printed_keys_type_their_text() {
        let modes = TerminalModes::default();
        assert_eq!(bytes(&event("key_a", "", "a", Some('a')), &modes), b"a");
        assert_eq!(
            bytes(&event("key_a", "shift", "A", Some('a')), &modes),
            b"A"
        );
        assert_eq!(
            text(&event("key_e", "", "\u{e9}", Some('e')), &modes),
            "\u{e9}"
        );
        assert_eq!(
            text(&event("key_e", "", "\u{1f600}", Some('e')), &modes),
            "\u{1f600}"
        );
        assert_eq!(bytes(&plain("space"), &modes), b" ");
        assert_eq!(
            bytes(&event("unidentified", "", "x", Some('x')), &modes),
            b"x"
        );
    }

    #[test]
    fn control_keys_write_the_control_byte() {
        let modes = TerminalModes::default();
        assert_eq!(
            bytes(&event("key_c", "ctrl", "", Some('c')), &modes),
            [0x03]
        );
        assert_eq!(
            bytes(&event("key_d", "ctrl", "", Some('d')), &modes),
            [0x04]
        );
        assert_eq!(
            bytes(&event("key_z", "ctrl", "", Some('z')), &modes),
            [0x1a]
        );
        assert_eq!(
            bytes(&event("key_j", "ctrl", "", Some('j')), &modes),
            [0x0a]
        );
        assert_eq!(
            bytes(&event("key_h", "ctrl", "", Some('h')), &modes),
            [0x08]
        );
        assert_eq!(
            bytes(&event("space", "ctrl", "", Some(' ')), &modes),
            [0x00]
        );
        assert_eq!(
            bytes(&event("digit_2", "ctrl", "", Some('2')), &modes),
            [0x00]
        );
        assert_eq!(
            bytes(&event("digit_6", "ctrl", "", Some('6')), &modes),
            [0x1e]
        );
        assert_eq!(
            bytes(&event("backslash", "ctrl", "", Some('\\')), &modes),
            [0x1c]
        );
        assert_eq!(
            bytes(&event("bracket_right", "ctrl", "", Some(']')), &modes),
            [0x1d]
        );
        // The control byte wins over the text the client also reported.
        assert_eq!(
            bytes(&event("key_a", "ctrl", "a", Some('a')), &modes),
            [0x01]
        );
    }

    /// Tab, carriage return and ESC are what some control keys would produce;
    /// a key event must not invent them, so those keys write nothing.
    #[test]
    fn the_control_keys_that_would_be_a_sequence_write_nothing() {
        let modes = TerminalModes::default();
        for (key, unshifted) in [
            ("key_i", 'i'),
            ("key_m", 'm'),
            ("bracket_left", '['),
            ("minus", '-'),
            ("backquote", '`'),
        ] {
            assert!(
                bytes(&event(key, "ctrl", "", Some(unshifted)), &modes).is_empty(),
                "ctrl+{unshifted} must write nothing"
            );
        }
    }

    #[test]
    fn alt_prefixes_an_escape() {
        let modes = TerminalModes::default();
        assert_eq!(
            bytes(&event("key_a", "alt", "a", Some('a')), &modes),
            b"\x1ba"
        );
        assert_eq!(
            bytes(&event("key_a", "ctrl+alt", "", Some('a')), &modes),
            [0x1b, 0x01]
        );
        assert_eq!(
            bytes(&event("digit_6", "ctrl+alt", "", Some('6')), &modes),
            [0x1b, 0x1e]
        );
        assert_eq!(
            bytes(&event("enter", "alt", "\r", Some('\r')), &modes),
            b"\x1b\r"
        );
        assert_eq!(
            bytes(&event("backspace", "alt", "\x7f", Some('\u{7f}')), &modes),
            b"\x1b\x7f"
        );
        assert_eq!(
            bytes(&event("space", "alt", " ", Some(' ')), &modes),
            b"\x1b "
        );
    }

    #[test]
    fn the_named_keys_write_their_own_sequences() {
        let modes = TerminalModes::default();
        assert_eq!(bytes(&event("enter", "", "\r", Some('\r')), &modes), b"\r");
        assert_eq!(bytes(&event("tab", "", "\t", Some('\t')), &modes), b"\t");
        assert_eq!(
            bytes(&event("backspace", "", "\x7f", Some('\u{7f}')), &modes),
            b"\x7f"
        );
        assert_eq!(bytes(&plain("escape"), &modes), b"\x1b");
        assert_eq!(
            bytes(&event("tab", "shift", "\t", Some('\t')), &modes),
            b"\x1b[Z"
        );
    }

    #[test]
    fn a_modified_enter_carries_its_modifiers() {
        let modes = TerminalModes::default();
        assert_eq!(
            text(&event("enter", "ctrl", "\r", Some('\r')), &modes),
            "\x1b[27;5;13~"
        );
        assert_eq!(
            text(&event("enter", "shift", "\r", Some('\r')), &modes),
            "\x1b[27;2;13~"
        );
        // A control key that a terminal has a byte for keeps it.
        assert_eq!(
            bytes(&event("backspace", "ctrl", "\x7f", Some('\x7f')), &modes),
            [0x08]
        );
        assert_eq!(
            bytes(
                &event("backspace", "ctrl+alt", "\x7f", Some('\x7f')),
                &modes
            ),
            [0x1b, 0x08]
        );
        // A composition result of several characters goes in whole.
        assert_eq!(
            bytes(&event("key_e", "", "\u{103}\u{107}", Some('e')), &modes),
            "\u{103}\u{107}".as_bytes()
        );
    }

    /// A program that turns on application cursor keys gets the SS3 form; with
    /// a modifier the sequence always carries the parameter, and the mode is
    /// ignored, which is what the reference encoder does.
    #[test]
    fn cursor_keys_follow_the_programs_mode_until_a_modifier_decides() {
        let normal = TerminalModes::default();
        let application = TerminalModes::default().with_cursor_keys(true);
        assert_eq!(bytes(&plain("arrow_up"), &normal), b"\x1b[A");
        assert_eq!(bytes(&plain("arrow_up"), &application), b"\x1bOA");
        assert_eq!(bytes(&plain("arrow_left"), &normal), b"\x1b[D");
        assert_eq!(bytes(&plain("arrow_left"), &application), b"\x1bOD");
        assert_eq!(bytes(&plain("home"), &normal), b"\x1b[H");
        assert_eq!(bytes(&plain("home"), &application), b"\x1bOH");
        assert_eq!(bytes(&plain("end"), &normal), b"\x1b[F");
        assert_eq!(bytes(&plain("end"), &application), b"\x1bOF");
        assert_eq!(
            bytes(&event("arrow_up", "ctrl", "", None), &application),
            b"\x1b[1;5A"
        );
    }

    #[test]
    fn every_modifier_combination_of_a_cursor_key_matches_the_reference() {
        let modes = TerminalModes::default();
        for (mods, expected) in [
            ("shift", "\x1b[1;2A"),
            ("alt", "\x1b[1;3A"),
            ("alt+shift", "\x1b[1;4A"),
            ("ctrl", "\x1b[1;5A"),
            ("ctrl+shift", "\x1b[1;6A"),
            ("ctrl+alt", "\x1b[1;7A"),
            ("super", "\x1b[1;9C"),
        ] {
            let key = if mods == "super" {
                "arrow_right"
            } else {
                "arrow_up"
            };
            assert_eq!(
                text(&event(key, mods, "", None), &modes),
                expected,
                "{mods}"
            );
        }
    }

    #[test]
    fn edit_and_page_keys_use_their_tilde_codes() {
        let modes = TerminalModes::default();
        assert_eq!(bytes(&plain("insert"), &modes), b"\x1b[2~");
        assert_eq!(bytes(&plain("delete"), &modes), b"\x1b[3~");
        assert_eq!(bytes(&plain("page_up"), &modes), b"\x1b[5~");
        assert_eq!(bytes(&plain("page_down"), &modes), b"\x1b[6~");
        assert_eq!(
            bytes(&event("delete", "shift", "", None), &modes),
            b"\x1b[3;2~"
        );
        assert_eq!(
            bytes(&event("insert", "ctrl", "", None), &modes),
            b"\x1b[2;5~"
        );
        assert_eq!(
            bytes(&event("page_up", "alt", "", None), &modes),
            b"\x1b[5;3~"
        );
    }

    #[test]
    fn function_keys_use_their_own_codes() {
        let modes = TerminalModes::default();
        assert_eq!(bytes(&plain("f1"), &modes), b"\x1bOP");
        assert_eq!(bytes(&plain("f5"), &modes), b"\x1b[15~");
        assert_eq!(bytes(&plain("f12"), &modes), b"\x1b[24~");
        assert_eq!(bytes(&plain("f13"), &modes), b"\x1b[25~");
        assert_eq!(bytes(&plain("f20"), &modes), b"\x1b[34~");
        assert_eq!(bytes(&plain("f24"), &modes), b"\x1b[45~");
        assert_eq!(bytes(&event("f1", "shift", "", None), &modes), b"\x1b[1;2P");
        assert_eq!(bytes(&event("f5", "ctrl", "", None), &modes), b"\x1b[15;5~");
        assert_eq!(bytes(&event("f12", "alt", "", None), &modes), b"\x1b[24;3~");
    }

    /// The keypad keys type their characters, whatever the keypad mode says,
    /// which is what the reference block did for all of them.
    #[test]
    fn keypad_keys_type_their_characters() {
        let numeric = TerminalModes::default();
        let application = TerminalModes::default().with_keypad(true);
        for modes in [&numeric, &application] {
            assert_eq!(bytes(&plain("numpad_5"), modes), b"5");
            assert_eq!(bytes(&plain("numpad_add"), modes), b"+");
            assert_eq!(bytes(&plain("numpad_multiply"), modes), b"*");
            assert_eq!(bytes(&plain("numpad_enter"), modes), b"\r");
            assert_eq!(bytes(&plain("numpad_decimal"), modes), b".");
        }
    }

    #[test]
    fn a_released_key_writes_nothing_and_a_repeat_writes_the_key() {
        let modes = TerminalModes::default();
        let mut released = event("key_a", "", "a", Some('a'));
        released.action = Action::Release;
        assert!(bytes(&released, &modes).is_empty());
        let mut repeated = event("key_a", "", "a", Some('a'));
        repeated.action = Action::Repeat;
        assert_eq!(bytes(&repeated, &modes), b"a");
    }

    /// Super (Command on a Mac) is the client's own modifier: a character is
    /// still typed, and a cursor key reports it as a parameter.
    #[test]
    fn super_keeps_the_character_and_joins_the_parameter() {
        let modes = TerminalModes::default();
        assert_eq!(
            bytes(&event("key_a", "super", "a", Some('a')), &modes),
            b"a"
        );
        assert_eq!(
            bytes(&event("key_a", "super+shift", "A", Some('a')), &modes),
            b"A"
        );
    }

    /// The lock names never change the encoding, and the schema's names are the
    /// only ones accepted.
    #[test]
    fn the_lock_modifiers_do_not_change_a_key_and_an_unknown_name_is_an_error() {
        let modes = TerminalModes::default();
        assert_eq!(
            bytes(&event("key_a", "caps_lock", "A", Some('a')), &modes),
            b"A"
        );
        assert_eq!(
            bytes(&event("numpad_5", "num_lock", "", None), &modes),
            b"5"
        );
        assert!(Mods::parse("hyper").is_err());
        assert!(!Mods::parse("").expect("no modifiers").any());
    }

    #[test]
    fn a_paste_is_bracketed_only_when_the_program_asked_for_it() {
        let plain = TerminalModes::default();
        let bracketed = TerminalModes::default().with_bracketed_paste(true);
        assert_eq!(paste("echo hi\n", &plain), b"echo hi\r");
        assert_eq!(
            paste("echo hi\n", &bracketed),
            b"\x1b[200~echo hi\n\x1b[201~"
        );
        assert_eq!(paste("a\nb\tc", &bracketed), b"\x1b[200~a\nb\tc\x1b[201~");
    }

    fn mouse_modes(tracking: MouseTracking, encoding: MouseEncoding) -> TerminalModes {
        TerminalModes::default().with_mouse(tracking, encoding)
    }

    #[test]
    fn a_mouse_press_and_release_match_the_reference() {
        let modes = mouse_modes(MouseTracking::Button, MouseEncoding::Sgr);
        let press = serde_json::json!({"action": "press", "button": "left", "x": 5, "y": 3});
        assert_eq!(mouse(&press, &modes).expect("press"), b"\x1b[<0;6;4M");
        let release = serde_json::json!({"action": "release", "button": "left", "x": 5, "y": 3});
        assert_eq!(mouse(&release, &modes).expect("release"), b"\x1b[<0;6;4m");
        let right = serde_json::json!({
            "action": "press", "button": "right", "x": 1, "y": 1, "mods": "shift"
        });
        assert_eq!(mouse(&right, &modes).expect("right"), b"\x1b[<6;2;2M");
    }

    #[test]
    fn the_other_mouse_encodings_match_the_reference() {
        let x10 = mouse_modes(MouseTracking::Button, MouseEncoding::X10);
        let press = serde_json::json!({"action": "press", "button": "left", "x": 5, "y": 3});
        assert_eq!(mouse(&press, &x10).expect("press"), b"\x1b[M &$");
        let release = serde_json::json!({"action": "release", "button": "left", "x": 5, "y": 3});
        assert_eq!(mouse(&release, &x10).expect("release"), b"\x1b[M#&$");

        let urxvt = mouse_modes(MouseTracking::Button, MouseEncoding::Urxvt);
        assert_eq!(mouse(&press, &urxvt).expect("press"), b"\x1b[32;6;4M");
    }

    #[test]
    fn a_drag_is_only_encoded_for_a_tracking_mode_that_asks_for_it() {
        let drag = serde_json::json!({
            "action": "motion", "buttons": {"left": true}, "x": 7, "y": 4
        });
        let button_only = mouse_modes(MouseTracking::Button, MouseEncoding::Sgr);
        assert!(
            mouse(&drag, &button_only).expect("motion").is_empty(),
            "a mode that only tracks presses must not see a drag"
        );
        let dragging = mouse_modes(MouseTracking::ButtonDrag, MouseEncoding::Sgr);
        assert_eq!(mouse(&drag, &dragging).expect("motion"), b"\x1b[<32;8;5M");
        let idle = mouse_modes(MouseTracking::ButtonDrag, MouseEncoding::Sgr);
        let no_buttons = serde_json::json!({"action": "motion", "buttons": {}, "x": 7, "y": 4});
        assert!(mouse(&no_buttons, &idle).expect("motion").is_empty());
    }

    #[test]
    fn a_wheel_is_a_button_press_the_way_the_reference_reports_it() {
        let modes = mouse_modes(MouseTracking::Button, MouseEncoding::Sgr);
        assert_eq!(
            wheel(&serde_json::json!({"delta_y": 1, "x": 5, "y": 3}), &modes).expect("up"),
            b"\x1b[<65;6;4M"
        );
        assert_eq!(
            wheel(&serde_json::json!({"delta_y": -1, "x": 5, "y": 3}), &modes).expect("down"),
            b"\x1b[<64;6;4M"
        );
        assert!(
            wheel(&serde_json::json!({"delta_y": 0, "x": 5, "y": 3}), &modes)
                .expect("still")
                .is_empty()
        );
        let x10 = mouse_modes(MouseTracking::Button, MouseEncoding::X10);
        assert_eq!(
            wheel(&serde_json::json!({"delta_y": 1, "x": 5, "y": 3}), &x10).expect("up"),
            b"\x1b[Ma&$"
        );
    }

    #[test]
    fn mouse_and_wheel_events_write_nothing_without_mouse_reporting() {
        let off = TerminalModes::default();
        let press = serde_json::json!({"action": "press", "button": "left", "x": 1, "y": 1});
        assert!(mouse(&press, &off).expect("press").is_empty());
        assert!(
            wheel(&serde_json::json!({"delta_y": 1, "x": 1, "y": 1}), &off)
                .expect("wheel")
                .is_empty()
        );
    }

    #[test]
    fn a_key_event_is_read_with_the_fields_the_schema_names() {
        let payload = serde_json::json!({
            "key": "key_g",
            "mods": "ctrl",
            "consumed_mods": "",
            "text": "",
            "unshifted_codepoint": 103,
            "composing": false,
            "action": "press"
        });
        let parsed = KeyEvent::parse(&payload).expect("the example from the schema");
        assert_eq!(parsed.key, "key_g");
        assert!(parsed.mods.ctrl());
        assert_eq!(parsed.unshifted, Some('g'));
        assert_eq!(parsed.action, Action::Press);
        assert_eq!(encode(&parsed, &TerminalModes::default()), [0x07]);
    }

    #[test]
    fn a_payload_without_the_optional_fields_is_read_as_empty() {
        let parsed = KeyEvent::parse(&serde_json::json!({"key": "arrow_up"})).expect("a bare key");
        assert_eq!(parsed.text, "");
        assert_eq!(parsed.unshifted, None);
        assert_eq!(parsed.action, Action::Press);
        assert!(!parsed.mods.any());
        assert_eq!(encode(&parsed, &TerminalModes::default()), b"\x1b[A");
    }

    #[test]
    fn a_payload_that_names_no_key_or_an_unknown_action_is_refused() {
        assert!(KeyEvent::parse(&serde_json::json!({"mods": "ctrl"})).is_err());
        assert!(
            KeyEvent::parse(&serde_json::json!({"key": "key_a", "action": "double_press"}))
                .is_err()
        );
        assert!(KeyEvent::parse(&serde_json::json!({"key": "key_a", "mods": "hyper"})).is_err());
    }
}
