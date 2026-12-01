//! Where in a terminal byte stream an in-band Rex message may be inserted.
//!
//! The Rex terminal stream carries the host's own messages as APC escape
//! sequences between the bytes the terminal produced. They are only safe to
//! apply "where they are safe to apply", that is, between complete escape
//! sequences: an APC placed inside a CSI or an OSC string would be swallowed
//! by the terminal parser as part of that sequence.
//!
//! The bridge forwards the daemon's bytes in chunks it does not choose, so it
//! tracks the parser state the forwarded bytes leave the terminal in. A
//! message due now is sent before the next chunk when the state is ground, and
//! otherwise waits for the next chunk that ends in ground.
//!
//! This is deliberately not a terminal emulator: it only follows the escape
//! sequences (ECMA-48) far enough to know when none is open.

/// The parser state at the end of the bytes seen so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Between sequences: text, or no bytes yet.
    Ground,
    /// After a lone ESC, before the byte that names the sequence.
    Escape,
    /// Between the intermediates of an escape sequence and its final byte.
    EscapeIntermediate,
    /// Inside a control sequence, `ESC [`.
    Csi,
    /// Inside a control sequence after its parameter bytes, `ESC [ … <intermediate>`.
    CsiIntermediate,
    /// Inside an operating system command, `ESC ]`, ended by BEL or ST.
    Osc,
    /// Inside a device control string, `ESC P`, ended by ST.
    Dcs,
    /// Inside a start-of-string or application-program command, `ESC X`,
    /// `ESC ^` or `ESC _`, ended by ST.
    Sos,
}

/// The identifier of a control string, `ESC <final>`.
#[derive(Debug, Clone, Copy)]
enum ControlString {
    Osc,
    Dcs,
    Sos,
}

/// The parser state of the forwarded terminal bytes.
#[derive(Debug, Clone, Copy)]
pub struct SequenceState {
    state: State,
    /// The control string being read, so a BEL ends only an OSC.
    string: Option<ControlString>,
}

impl Default for SequenceState {
    fn default() -> Self {
        Self::new()
    }
}

impl SequenceState {
    /// A stream that has seen no bytes yet.
    pub fn new() -> Self {
        Self {
            state: State::Ground,
            string: None,
        }
    }

    /// Whether an in-band message may be inserted after the bytes seen so far.
    pub fn is_ground(&self) -> bool {
        self.state == State::Ground
    }

    /// Follow the bytes the terminal will read.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.step(byte);
        }
    }

    fn step(&mut self, byte: u8) {
        match self.state {
            State::Ground => match byte {
                0x1B => self.state = State::Escape,
                // CAN and SUB abort a sequence; in ground they are ignored.
                0x18 | 0x1A => {}
                _ => {}
            },
            State::Escape => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                b'[' => self.state = State::Csi,
                b']' => self.enter(State::Osc, ControlString::Osc),
                b'P' => self.enter(State::Dcs, ControlString::Dcs),
                b'X' | b'^' | b'_' => self.enter(State::Sos, ControlString::Sos),
                0x20..=0x2F => self.state = State::EscapeIntermediate,
                // A final byte in 0x30..=0x7E ends the escape sequence.
                0x30..=0x7E => self.state = State::Ground,
                // Anything else is ignored or aborts; treat it as ground.
                _ => self.state = State::Ground,
            },
            State::EscapeIntermediate => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                0x20..=0x2F => {}
                0x30..=0x7E => self.state = State::Ground,
                _ => self.state = State::Ground,
            },
            State::Csi => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                0x20..=0x2F => self.state = State::CsiIntermediate,
                0x30..=0x3F => {}
                0x40..=0x7E => self.state = State::Ground,
                _ => {}
            },
            State::CsiIntermediate => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                0x20..=0x2F => {}
                0x30..=0x7E => self.state = State::Ground,
                _ => {}
            },
            State::Osc | State::Dcs | State::Sos => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                0x07 if matches!(self.string, Some(ControlString::Osc)) => {
                    self.state = State::Ground
                }
                _ => {}
            },
        }
    }

    fn enter(&mut self, state: State, string: ControlString) {
        self.state = state;
        self.string = Some(string);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_and_a_snapshot_leave_the_stream_ground() {
        let mut state = SequenceState::new();
        assert!(state.is_ground());
        state.feed(b"hello from pohunek\r\n");
        assert!(state.is_ground());
        state.feed("žluťoučký kůň".as_bytes());
        assert!(state.is_ground());
    }

    #[test]
    fn a_split_escape_sequence_is_not_ground_until_its_final_byte() {
        let mut state = SequenceState::new();
        state.feed(b"abc\x1b[1");
        assert!(!state.is_ground(), "a part of a CSI is open");
        state.feed(b"2;40");
        assert!(!state.is_ground());
        state.feed(b"Hdef");
        assert!(state.is_ground(), "the CSI final byte ends it");
    }

    #[test]
    fn an_operating_system_command_ends_at_bel_or_st() {
        let mut state = SequenceState::new();
        state.feed(b"\x1b]8;;https://example.com");
        assert!(!state.is_ground());
        state.feed(b"\x07link");
        assert!(state.is_ground(), "BEL ends an OSC");

        state.feed(b"\x1b]0;title\x1b");
        assert!(!state.is_ground());
        state.feed(b"\\");
        assert!(state.is_ground(), "ST ends an OSC");
    }

    #[test]
    fn a_control_string_is_not_ended_by_bel_or_a_lone_escape() {
        let mut state = SequenceState::new();
        state.feed(b"\x1bP1$r");
        assert!(!state.is_ground(), "a DCS string is open");
        state.feed(b"\x07");
        assert!(!state.is_ground(), "BEL does not end a DCS string");
        state.feed(b"\x1b\\");
        assert!(state.is_ground(), "ST ends it");
    }

    #[test]
    fn an_escape_intermediate_keeps_the_sequence_open() {
        let mut state = SequenceState::new();
        state.feed(b"\x1b(");
        assert!(!state.is_ground());
        state.feed(b"B");
        assert!(
            state.is_ground(),
            "the character-set designation ends at its final byte"
        );
    }

    #[test]
    fn cancelling_a_sequence_returns_to_ground() {
        let mut state = SequenceState::new();
        state.feed(b"\x1b[12");
        assert!(!state.is_ground());
        state.feed(&[0x18]);
        assert!(state.is_ground(), "CAN aborts the sequence");
    }

    #[test]
    fn a_rex_apc_itself_is_a_string_that_ends_at_st() {
        let mut state = SequenceState::new();
        let apc = b"\x1b_rex1;7;{\"type\":\"resize\"}\x1b\\";
        state.feed(apc);
        assert!(
            state.is_ground(),
            "a whole APC leaves the parser between sequences"
        );
    }
}
