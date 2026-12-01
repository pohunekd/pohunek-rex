//! Where in a terminal byte stream an in-band Rex message may be inserted.
//!
//! The Rex terminal stream carries the host's own messages as APC escape
//! sequences between the bytes the terminal produced. They are only safe to
//! apply "where they are safe to apply", that is, between complete escape
//! sequences and between complete characters: an APC placed inside a CSI or an
//! OSC string would be swallowed by the terminal parser as part of that
//! sequence, and one placed inside a UTF-8 character would damage both.
//!
//! The bridge forwards the daemon's bytes in chunks it does not choose, so it
//! tracks the parser state the forwarded bytes leave the terminal in. A
//! message due now is sent before the next chunk when the state is ground, and
//! otherwise waits for the next event that puts the stream back in ground.
//!
//! Waiting is bounded: a stream that stops in the middle of a sequence would
//! otherwise hold the message for as long as the program stays quiet, which is
//! exactly the state a stale grid cannot escape from. [`insertion`] says when a
//! message may go out as it is, when it must abort the open sequence first, and
//! when it still has to wait.
//!
//! This is deliberately not a terminal emulator: it only follows the escape
//! sequences (ECMA-48) and the UTF-8 characters far enough to know when none is
//! open.

use std::time::Duration;

/// How long a message may wait for the stream to come back to ground.
///
/// Past it, and only once the stream has been *quiet* for that long, the open
/// sequence is cancelled with [`CANCEL`], which is the only byte that ends a
/// sequence without a final byte. The bound is on quiet time and not on the
/// time the message has been due, because a program that is still writing a long
/// OSC 52 or sixel payload is not stalled: cutting its sequence would draw the
/// rest of it on the grid as text. A sequence that only arrives in parts, as a
/// large OSC payload passing through a pipe, normally finishes well inside this
/// bound.
pub const HOLD_LIMIT: Duration = Duration::from_secs(1);

/// The byte that cancels an open escape sequence.
pub const CANCEL: u8 = 0x18;

/// What to do with an in-band message that is due at this point of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insertion {
    /// The stream is between sequences and characters: send the message now.
    Send,
    /// The stream has been inside a sequence for too long: send CAN first, so
    /// the sequence ends, and the message after it.
    SendAfterAbort,
    /// A sequence is open: keep the message until the stream is back in ground.
    Wait,
}

/// The insertion decision for a stream in the given state.
///
/// `quiet` is how long the stream has been without bytes, counted from the later
/// of the moment the message became due and the last chunk. `may_abort` is true
/// only for the hold timer: a flush that follows a chunk may never cancel a
/// sequence, because at that point the sequence may still be arriving.
///
pub fn insertion(ground: bool, quiet: Duration, may_abort: bool) -> Insertion {
    if ground {
        Insertion::Send
    } else if may_abort && quiet >= HOLD_LIMIT {
        Insertion::SendAfterAbort
    } else {
        Insertion::Wait
    }
}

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
    /// How many continuation bytes the UTF-8 character being read still needs.
    ///
    /// The stream can break a character anywhere, and a message inside one
    /// would turn it into two replacement characters and shift the line.
    continuations: u8,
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
            continuations: 0,
        }
    }

    /// Whether an in-band message may be inserted after the bytes seen so far.
    pub fn is_ground(&self) -> bool {
        self.state == State::Ground && self.continuations == 0
    }

    /// Follow the bytes the terminal will read.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.step(byte);
        }
    }

    fn step(&mut self, byte: u8) {
        // A control character never continues a character, and a byte that
        // cannot continue one ends it: the terminal draws a replacement for
        // the broken character and reads this byte on its own.
        if self.continuations > 0 {
            if matches!(byte, 0x80..=0xBF) {
                self.continuations -= 1;
                return;
            }
            self.continuations = 0;
        }

        match self.state {
            State::Ground => match byte {
                0x1B => self.state = State::Escape,
                // CAN and SUB abort a sequence; in ground they are ignored.
                0x18 | 0x1A => {}
                // The lead byte of a UTF-8 character: the character is not
                // complete until its continuation bytes arrive.
                0xC2..=0xDF => self.continuations = 1,
                0xE0..=0xEF => self.continuations = 2,
                0xF0..=0xF4 => self.continuations = 3,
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
                // A control character is executed and the escape goes on, as
                // the DEC parser does. A byte that no escape can contain ends
                // the escape instead of holding the stream open forever.
                0x00..=0x17 | 0x19 | 0x1C..=0x1F | 0x7F => {}
                _ => self.state = State::Ground,
            },
            State::EscapeIntermediate => match byte {
                0x1B => self.state = State::Escape,
                0x18 | 0x1A => self.state = State::Ground,
                0x20..=0x2F => {}
                0x30..=0x7E => self.state = State::Ground,
                0x00..=0x17 | 0x19 | 0x1C..=0x1F | 0x7F => {}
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
        state.feed(&[CANCEL]);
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

    #[test]
    fn a_split_two_byte_character_is_not_ground_until_its_second_byte() {
        let mut state = SequenceState::new();
        state.feed("ž".as_bytes()[..1].as_ref());
        assert!(
            !state.is_ground(),
            "a lead byte alone is half a character, so a message there would \
             turn it into two replacement characters"
        );
        state.feed("ž".as_bytes()[1..].as_ref());
        assert!(state.is_ground());
    }

    #[test]
    fn a_split_three_byte_character_is_not_ground_until_its_last_byte() {
        let character = "→".as_bytes();
        assert_eq!(character.len(), 3, "an arrow is a three-byte character");
        let mut state = SequenceState::new();
        state.feed(&character[..1]);
        assert!(!state.is_ground(), "no continuation byte yet");
        state.feed(&character[1..2]);
        assert!(!state.is_ground(), "one continuation byte left");
        state.feed(&character[2..]);
        assert!(state.is_ground(), "the character is complete");
    }

    #[test]
    fn a_split_four_byte_character_is_not_ground_until_its_last_byte() {
        let character = "😀".as_bytes();
        assert_eq!(character.len(), 4);
        let mut state = SequenceState::new();
        state.feed(&character[..2]);
        assert!(!state.is_ground());
        state.feed(&character[2..]);
        assert!(state.is_ground());
    }

    #[test]
    fn a_byte_that_cannot_continue_a_character_ends_it() {
        let mut state = SequenceState::new();
        state.feed(&[0xE0, 0xA0]);
        assert!(!state.is_ground());
        // A broken character is not a reason to hold the stream: the terminal
        // draws a replacement and reads this byte on its own.
        state.feed(b"a");
        assert!(state.is_ground());
    }

    #[test]
    fn a_control_character_inside_an_escape_does_not_end_the_escape() {
        // The DEC parser executes a C0 control in the escape states and goes
        // on with the escape, so a tracker that returned to ground there would
        // insert a message into the middle of a sequence.
        let mut state = SequenceState::new();
        state.feed(b"\x1b(");
        state.feed(&[0x00, 0x07, 0x7F]);
        assert!(!state.is_ground(), "still inside the escape sequence");
        state.feed(b"B");
        assert!(state.is_ground());
    }

    #[test]
    fn a_message_is_sent_now_held_or_prefix_with_a_cancel() {
        assert_eq!(insertion(true, Duration::ZERO, false), Insertion::Send);
        assert_eq!(insertion(false, Duration::ZERO, true), Insertion::Wait);
        assert_eq!(
            insertion(false, HOLD_LIMIT - Duration::from_millis(1), true),
            Insertion::Wait
        );
        assert_eq!(
            insertion(false, HOLD_LIMIT, true),
            Insertion::SendAfterAbort,
            "a stream that has been quiet inside a sequence gives up the bound, not the message"
        );
        assert_eq!(insertion(true, HOLD_LIMIT * 2, true), Insertion::Send);
    }

    #[test]
    fn only_the_hold_timer_may_cancel_a_sequence() {
        // A flush that follows a chunk sees the bytes still arriving, so it may
        // wait for as long as the program keeps writing.
        assert_eq!(
            insertion(false, HOLD_LIMIT * 60, false),
            Insertion::Wait,
            "a sequence that is still arriving must never be cancelled"
        );
        assert_eq!(
            insertion(false, HOLD_LIMIT * 60, true),
            Insertion::SendAfterAbort,
            "the timer may cancel it once the stream is quiet"
        );
    }
}
