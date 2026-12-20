use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use vte::{Params, Parser, Perform};

pub const DEFAULT_MAX_SCROLLBACK: usize = 2_000;
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnsiColor {
    Default,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightCyan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextStyle {
    pub fg: AnsiColor,
    pub bold: bool,
}

impl Default for TextStyle {
    fn default() -> Self {
        Self {
            fg: AnsiColor::Default,
            bold: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StyledSpan {
    pub text: String,
    pub style: TextStyle,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLine {
    pub spans: Vec<StyledSpan>,
}

impl TerminalLine {
    pub fn plain_text(&self) -> String {
        let mut s = String::new();
        for sp in &self.spans {
            s.push_str(&sp.text);
        }
        s
    }

    fn push_char(&mut self, c: char, style: TextStyle) {
        if let Some(last) = self.spans.last_mut() {
            if last.style == style {
                last.text.push(c);
                return;
            }
        }
        let mut text = String::with_capacity(16);
        text.push(c);
        self.spans.push(StyledSpan { text, style });
    }

    fn pop_char(&mut self) {
        if let Some(last) = self.spans.last_mut() {
            last.text.pop();
            if last.text.is_empty() {
                self.spans.pop();
            }
        }
    }
}

/// Bounded scrollback ANSI/VT100 terminal buffer powered by `vte`.
pub struct AnsiTerminalBuffer {
    parser: Parser,
    state: TerminalState,
}

struct TerminalState {
    lines: VecDeque<TerminalLine>,
    current: TerminalLine,
    style: TextStyle,
    max_scrollback: usize,
}

impl AnsiTerminalBuffer {
    pub fn new(max_scrollback: usize) -> Self {
        Self {
            parser: Parser::new(),
            state: TerminalState {
                lines: VecDeque::with_capacity(max_scrollback.min(512)),
                current: TerminalLine::default(),
                style: TextStyle::default(),
                max_scrollback: max_scrollback.max(1),
            },
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.state, bytes);
    }

    pub fn lines(&self) -> &VecDeque<TerminalLine> {
        &self.state.lines
    }

    pub fn current_line(&self) -> &TerminalLine {
        &self.state.current
    }

    pub fn current_style(&self) -> TextStyle {
        self.state.style
    }

    pub fn clear(&mut self) {
        self.state.lines.clear();
        self.state.current = TerminalLine::default();
    }
}

impl TerminalState {
    fn commit_line(&mut self) {
        let finished = std::mem::take(&mut self.current);
        if self.lines.len() >= self.max_scrollback {
            self.lines.pop_front();
        }
        self.lines.push_back(finished);
    }
}

impl Perform for TerminalState {
    fn print(&mut self, c: char) {
        self.current.push_char(c, self.style);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            b'\n' => self.commit_line(),
            b'\r' => {
                // Carriage return resets current line for progress bars / overwrites
                self.current.spans.clear();
            }
            0x08 => {
                // Backspace
                self.current.pop_char();
            }
            b'\t' => {
                for _ in 0..4 {
                    self.current.push_char(' ', self.style);
                }
            }
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, _intermediates: &[u8], _ignore: bool, action: char) {
        match action {
            'm' => {
                if params.is_empty() {
                    self.style = TextStyle::default();
                    return;
                }
                for param in params.iter() {
                    let code = param.first().copied().unwrap_or(0);
                    match code {
                        0 => self.style = TextStyle::default(),
                        1 => self.style.bold = true,
                        22 => self.style.bold = false,
                        30 => self.style.fg = AnsiColor::Black,
                        31 => self.style.fg = AnsiColor::Red,
                        32 => self.style.fg = AnsiColor::Green,
                        33 => self.style.fg = AnsiColor::Yellow,
                        34 => self.style.fg = AnsiColor::Blue,
                        35 => self.style.fg = AnsiColor::Magenta,
                        36 => self.style.fg = AnsiColor::Cyan,
                        37 => self.style.fg = AnsiColor::White,
                        39 => self.style.fg = AnsiColor::Default,
                        91 => self.style.fg = AnsiColor::BrightRed,
                        92 => self.style.fg = AnsiColor::BrightGreen,
                        93 => self.style.fg = AnsiColor::BrightYellow,
                        96 => self.style.fg = AnsiColor::BrightCyan,
                        _ => {}
                    }
                }
            }
            'J' => {
                // Erase in display (e.g., `clear` sends CSI 2 J)
                let mode = params.iter().next().and_then(|p| p.first().copied()).unwrap_or(0);
                if mode == 2 || mode == 3 {
                    self.lines.clear();
                    self.current.spans.clear();
                }
            }
            _ => {}
        }
    }
}
