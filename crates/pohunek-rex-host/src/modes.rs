//! The terminal state a program asks for, followed from what it writes.
//!
//! A Rex terminal block receives key, paste, mouse and wheel events and turns
//! them into bytes itself, because it is the terminal: it knows whether the
//! program asked for application cursor keys (`ESC [ ? 1 h`), a keypad
//! (`ESC =`), bracketed paste (`ESC [ ? 2004 h`) or mouse reporting
//! (`ESC [ ? 1000 h` and friends). The bridge stands in for that block, so it
//! follows the same modes in the bytes it forwards to the client.
//!
//! Only the modes that change what an input event encodes are tracked. A mode
//! the bridge does not know is skipped, so a program that turns on something
//! new does not disturb the rest.

/// Which mouse events a program asked to receive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MouseTracking {
    /// The program did not ask for mouse reporting: a click belongs to the
    /// client's own selection.
    #[default]
    Off,
    /// Presses and releases only, mode 1000.
    Button,
    /// Presses, releases and drags with a button held, mode 1002.
    ButtonDrag,
    /// Every motion, mode 1003.
    Any,
}

/// How the program asked for a mouse position to be reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MouseEncoding {
    /// Three bytes after `ESC [ M`, the original encoding.
    #[default]
    X10,
    /// The same, with positions as UTF-8 when they do not fit a byte, mode 1005.
    Utf8,
    /// `ESC [ < button ; column ; row M`, mode 1006.
    Sgr,
    /// `ESC [ button ; column ; row M` with the button offset by 32, mode 1015.
    Urxvt,
    /// SGR with pixel coordinates, mode 1016.
    SgrPixels,
}

/// The terminal modes that change how an input event is encoded.
///
/// The parser state is part of the value so a mode sequence split across two
/// chunks is still read as one sequence, but it is not what a caller compares
/// or reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct TerminalModes {
    /// Application cursor keys (DECCKM): `ESC [ ? 1 h`.
    pub cursor_keys: bool,
    /// Application keypad: `ESC =`.
    pub keypad: bool,
    /// Bracketed paste: `ESC [ ? 2004 h`.
    pub bracketed_paste: bool,
    /// Mouse reporting, if the program asked for any.
    pub mouse: MouseTracking,
    /// The mouse encoding the program asked for.
    pub mouse_encoding: MouseEncoding,
    parser: Parser,
}

impl PartialEq for TerminalModes {
    fn eq(&self, other: &Self) -> bool {
        self.cursor_keys == other.cursor_keys
            && self.keypad == other.keypad
            && self.bracketed_paste == other.bracketed_paste
            && self.mouse == other.mouse
            && self.mouse_encoding == other.mouse_encoding
    }
}

impl Eq for TerminalModes {}

impl TerminalModes {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same modes with application cursor keys set, for the encoder tests
    /// and for a caller that reads them from somewhere else.
    #[cfg(test)]
    pub fn with_cursor_keys(self, set: bool) -> Self {
        Self {
            cursor_keys: set,
            ..self
        }
    }

    #[cfg(test)]
    pub fn with_keypad(self, set: bool) -> Self {
        Self {
            keypad: set,
            ..self
        }
    }

    #[cfg(test)]
    pub fn with_bracketed_paste(self, set: bool) -> Self {
        Self {
            bracketed_paste: set,
            ..self
        }
    }

    #[cfg(test)]
    pub fn with_mouse(self, tracking: MouseTracking, encoding: MouseEncoding) -> Self {
        Self {
            mouse: tracking,
            mouse_encoding: encoding,
            ..self
        }
    }

    /// Follow the bytes the terminal will read.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(applied) = self.parser.step(byte) {
                self.apply(applied);
            }
        }
    }
}

/// What one byte completed: a keypad mode, a private mode sequence or a reset.
#[derive(Debug, Clone, Copy, Default)]
struct Applied {
    keypad: Option<bool>,
    mode: Option<bool>,
    reset: Option<Reset>,
    numbers: [u16; MAX_PARAMETERS],
    count: u8,
}

/// A reset a program can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reset {
    /// `ESC c`, the hard reset: the terminal returns to its power-on state, so
    /// every mode this tracker follows goes back to its default. A crashed TUI
    /// that left mouse reporting on would otherwise keep writing mouse reports
    /// into the shell.
    Hard,
    /// `ESC [ ! p`, the soft reset: the modes a program sets for its own drawing
    /// survive, but the cursor keys and the keypad go back to their defaults.
    Soft,
}

/// Where the parser is, and the parameters it has read so far.
#[derive(Debug, Clone, Copy, Default)]
struct Parser {
    state: State,
    private: bool,
    numbers: [u16; MAX_PARAMETERS],
    count: u8,
    digits: u16,
}

const MAX_PARAMETERS: usize = 16;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    CsiParameters,
    CsiSoftReset,
}

impl Parser {
    fn reset(&mut self) {
        self.state = State::Ground;
        self.private = false;
        self.numbers = [0; MAX_PARAMETERS];
        self.count = 0;
        self.digits = 0;
    }

    fn push_number(&mut self) {
        if (self.count as usize) < MAX_PARAMETERS {
            self.numbers[self.count as usize] = self.digits;
            self.count += 1;
        }
        self.digits = 0;
    }

    fn step(&mut self, byte: u8) -> Option<Applied> {
        match self.state {
            State::Ground => {
                if byte == 0x1B {
                    self.state = State::Escape;
                }
                None
            }
            State::Escape => match byte {
                b'[' => {
                    self.state = State::Csi;
                    self.private = false;
                    self.count = 0;
                    self.digits = 0;
                    None
                }
                b'=' => {
                    self.reset();
                    Some(Applied {
                        keypad: Some(true),
                        ..Applied::default()
                    })
                }
                b'>' => {
                    self.reset();
                    Some(Applied {
                        keypad: Some(false),
                        ..Applied::default()
                    })
                }
                // `ESC c` is the hard reset.
                b'c' => {
                    self.reset();
                    Some(Applied {
                        reset: Some(Reset::Hard),
                        ..Applied::default()
                    })
                }
                // Any other escape sequence ends at its final byte and holds
                // no mode of this kind.
                0x20..=0x2F => {
                    self.state = State::EscapeIntermediate;
                    None
                }
                _ => {
                    self.state = State::Ground;
                    None
                }
            },
            State::EscapeIntermediate => {
                match byte {
                    // A fresh escape starts a new sequence, whatever the
                    // intermediate left open.
                    0x1B => self.state = State::Escape,
                    0x30..=0x7E => self.state = State::Ground,
                    _ => {}
                }
                None
            }
            State::Csi => match byte {
                // Only a private mode, `ESC [ ? … h`, is a terminal mode.
                b'?' => {
                    self.private = true;
                    self.count = 0;
                    self.digits = 0;
                    self.state = State::CsiParameters;
                    None
                }
                // `ESC [ ! p` is the soft reset.
                b'!' => {
                    self.state = State::CsiSoftReset;
                    None
                }
                0x40..=0x7E => {
                    self.state = State::Ground;
                    None
                }
                _ => None,
            },
            State::CsiSoftReset => {
                let applied = (byte == b'p').then_some(Applied {
                    reset: Some(Reset::Soft),
                    ..Applied::default()
                });
                self.reset();
                applied
            }
            State::CsiParameters => match byte {
                0x1B => {
                    self.state = State::Escape;
                    None
                }
                b'0'..=b'9' => {
                    self.digits = self
                        .digits
                        .saturating_mul(10)
                        .saturating_add(u16::from(byte - b'0'));
                    None
                }
                b';' => {
                    self.push_number();
                    None
                }
                b'h' | b'l' => {
                    self.push_number();
                    let applied = if self.private {
                        Some(Applied {
                            mode: Some(byte == b'h'),
                            numbers: self.numbers,
                            count: self.count,
                            keypad: None,
                            reset: None,
                        })
                    } else {
                        None
                    };
                    self.reset();
                    applied
                }
                0x20..=0x2F => {
                    // An intermediate byte means this is not a mode sequence.
                    self.private = false;
                    self.state = State::EscapeIntermediate;
                    None
                }
                0x40..=0x7E => {
                    self.reset();
                    None
                }
                _ => None,
            },
        }
    }
}

impl TerminalModes {
    fn apply(&mut self, applied: Applied) {
        if let Some(reset) = applied.reset {
            match reset {
                Reset::Hard => *self = Self::default(),
                Reset::Soft => {
                    self.cursor_keys = false;
                    self.keypad = false;
                }
            }
            return;
        }
        if let Some(keypad) = applied.keypad {
            self.keypad = keypad;
        }
        let Some(set) = applied.mode else {
            return;
        };
        for number in &applied.numbers[..applied.count as usize] {
            match number {
                1 => self.cursor_keys = set,
                2004 => self.bracketed_paste = set,
                1000 => self.set_mouse(set, MouseTracking::Button),
                1002 => self.set_mouse(set, MouseTracking::ButtonDrag),
                1003 => self.set_mouse(set, MouseTracking::Any),
                1005 => self.set_encoding(set, MouseEncoding::Utf8),
                1006 => self.set_encoding(set, MouseEncoding::Sgr),
                1015 => self.set_encoding(set, MouseEncoding::Urxvt),
                1016 => self.set_encoding(set, MouseEncoding::SgrPixels),
                _ => {}
            }
        }
    }

    fn set_mouse(&mut self, set: bool, tracking: MouseTracking) {
        if set {
            // A later mode replaces an earlier one.
            self.mouse = tracking;
        } else if self.mouse == tracking {
            self.mouse = MouseTracking::Off;
        }
    }

    fn set_encoding(&mut self, set: bool, encoding: MouseEncoding) {
        if set {
            self.mouse_encoding = encoding;
        } else if self.mouse_encoding == encoding {
            self.mouse_encoding = MouseEncoding::X10;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_terminal_has_the_defaults() {
        let modes = TerminalModes::new();
        assert!(!modes.cursor_keys);
        assert!(!modes.keypad);
        assert!(!modes.bracketed_paste);
        assert_eq!(modes.mouse, MouseTracking::Off);
        assert_eq!(modes.mouse_encoding, MouseEncoding::X10);
    }

    #[test]
    fn application_cursor_keys_are_followed() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1h");
        assert!(modes.cursor_keys);
        modes.feed(b"\x1b[?1l");
        assert!(!modes.cursor_keys);
    }

    #[test]
    fn bracketed_paste_is_followed() {
        let mut modes = TerminalModes::new();
        modes.feed(b"text\x1b[?2004hmore");
        assert!(modes.bracketed_paste);
        modes.feed(b"\x1b[?2004l");
        assert!(!modes.bracketed_paste);
    }

    #[test]
    fn a_mode_sequence_split_across_chunks_is_still_read() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?200");
        assert!(!modes.bracketed_paste, "the sequence is not complete yet");
        modes.feed(b"4h");
        assert!(modes.bracketed_paste);
    }

    #[test]
    fn several_modes_in_one_sequence_are_all_applied() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1000;1006h");
        assert_eq!(modes.mouse, MouseTracking::Button);
        assert_eq!(modes.mouse_encoding, MouseEncoding::Sgr);
    }

    #[test]
    fn the_mouse_tracking_modes_replace_each_other() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1000h");
        assert_eq!(modes.mouse, MouseTracking::Button);
        modes.feed(b"\x1b[?1002h");
        assert_eq!(modes.mouse, MouseTracking::ButtonDrag);
        modes.feed(b"\x1b[?1003h");
        assert_eq!(modes.mouse, MouseTracking::Any);
        modes.feed(b"\x1b[?1003l");
        assert_eq!(modes.mouse, MouseTracking::Off);
        // Turning off a mode the terminal is not in keeps the one it is in.
        modes.feed(b"\x1b[?1000h");
        modes.feed(b"\x1b[?1003l");
        assert_eq!(modes.mouse, MouseTracking::Button);
    }

    #[test]
    fn the_mouse_encodings_replace_each_other() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1006h");
        assert_eq!(modes.mouse_encoding, MouseEncoding::Sgr);
        modes.feed(b"\x1b[?1015h");
        assert_eq!(modes.mouse_encoding, MouseEncoding::Urxvt);
        modes.feed(b"\x1b[?1015l");
        assert_eq!(modes.mouse_encoding, MouseEncoding::X10);
        modes.feed(b"\x1b[?1006h\x1b[?1006l");
        assert_eq!(modes.mouse_encoding, MouseEncoding::X10);
    }

    #[test]
    fn the_keypad_modes_are_the_escape_ones() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b=");
        assert!(modes.keypad);
        modes.feed(b"\x1b>");
        assert!(!modes.keypad);
    }

    #[test]
    fn other_sequences_are_ignored() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[2J\x1b[H\x1b]0;title\x07plain text");
        assert_eq!(modes, TerminalModes::new());
        // An ANSI mode is not a terminal mode of this kind.
        modes.feed(b"\x1b[4h");
        assert_eq!(modes, TerminalModes::new());
    }

    #[test]
    fn a_plain_escape_before_a_mode_does_not_confuse_the_tracker() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b(\x1b[?1h");
        assert!(modes.cursor_keys);
    }

    #[test]
    fn a_reset_sequence_does_not_leave_a_parameter_behind() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1000;");
        modes.feed(b"\x1b[?1h");
        assert!(modes.cursor_keys, "the new sequence starts from scratch");
        assert_eq!(
            modes.mouse,
            MouseTracking::Off,
            "a sequence that never finished applies nothing"
        );
    }

    /// `ESC c` is the hard reset: the terminal goes back to its power-on state,
    /// so every mode this tracker follows does too. A crashed TUI that left mouse
    /// reporting on would otherwise keep writing mouse reports into the shell.
    #[test]
    fn the_hard_reset_clears_every_mode() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1h\x1b=\x1b[?2004h\x1b[?1003h\x1b[?1006h");
        assert!(modes.cursor_keys && modes.keypad && modes.bracketed_paste);
        assert_eq!(modes.mouse, MouseTracking::Any);
        modes.feed(b"\x1bc");
        assert_eq!(modes, TerminalModes::new());
        assert_eq!(modes.mouse, MouseTracking::Off);
        assert_eq!(modes.mouse_encoding, MouseEncoding::X10);
    }

    /// `ESC [ ! p` is the soft reset: the modes a program set for its own
    /// drawing survive, but the cursor keys and the keypad go back.
    #[test]
    fn the_soft_reset_clears_the_cursor_keys_and_the_keypad() {
        let mut modes = TerminalModes::new();
        modes.feed(b"\x1b[?1h\x1b=\x1b[?2004h\x1b[?1000h");
        modes.feed(b"\x1b[!p");
        assert!(!modes.cursor_keys);
        assert!(!modes.keypad);
        assert!(
            modes.bracketed_paste,
            "a soft reset keeps the program's modes"
        );
        assert_eq!(modes.mouse, MouseTracking::Button);
    }
}
