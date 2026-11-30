//! The part of TOML `cs` reads: tables, dotted keys, strings, integers, booleans, arrays and
//! inline tables. Values it does not need (floats, dates) are kept as their text, so a
//! hand-edited `Cargo.toml` still parses.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    String(String),
    Integer(i64),
    Boolean(bool),
    Array(Vec<Value>),
    /// An inline table, in key order.
    Table(Vec<(String, Value)>),
    /// A value `cs` does not interpret (a float or a date), as written.
    Other(String),
}

impl Value {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "a string",
            Self::Integer(_) => "an integer",
            Self::Boolean(_) => "a boolean",
            Self::Array(_) => "an array",
            Self::Table(_) => "a table",
            Self::Other(_) => "a value",
        }
    }

    /// `key` of an inline table.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Table(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// One `key = value`, under the table header it follows (dotted keys folded into the table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub table: String,
    pub key: String,
    pub value: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Document {
    pub entries: Vec<Entry>,
    /// Every `[table]` and `[[table]]` header, in order.
    pub tables: Vec<String>,
}

impl Document {
    pub fn get(&self, table: &str, key: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|entry| entry.table == table && entry.key == key)
            .map(|entry| &entry.value)
    }

    /// The entries directly under `table`.
    pub fn table<'a>(&'a self, table: &'a str) -> impl Iterator<Item = &'a Entry> {
        self.entries
            .iter()
            .filter(move |entry| entry.table == table)
    }

    /// Whether `table` has a header or any key.
    pub fn has_table(&self, table: &str) -> bool {
        self.tables.iter().any(|name| name == table) || self.table(table).next().is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

pub fn parse(text: &str) -> Result<Document, ParseError> {
    let mut parser = Parser {
        chars: text.chars().collect(),
        at: 0,
        line: 1,
    };
    let mut document = Document::default();
    let mut table = String::new();
    loop {
        parser.skip_blank_lines();
        let Some(c) = parser.peek() else {
            return Ok(document);
        };
        if c == '[' {
            parser.bump();
            let array = parser.eat('[');
            parser.skip_spaces();
            let path = parser.key_path()?;
            parser.skip_spaces();
            parser.expect(']')?;
            if array {
                parser.expect(']')?;
            }
            parser.end_of_line()?;
            table = path.join(".");
            document.tables.push(table.clone());
        } else {
            let mut path = parser.key_path()?;
            parser.skip_spaces();
            parser.expect('=')?;
            parser.skip_spaces();
            let value = parser.value()?;
            parser.end_of_line()?;
            let key = path.pop().unwrap_or_default();
            let mut full = table.clone();
            for part in path {
                if !full.is_empty() {
                    full.push('.');
                }
                full.push_str(&part);
            }
            document.entries.push(Entry {
                table: full,
                key,
                value,
            });
        }
    }
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    line: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(i, c)| self.chars.get(self.at + i) == Some(&c))
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += 1;
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError {
            line: self.line,
            message: message.into(),
        })
    }

    fn expect(&mut self, c: char) -> Result<(), ParseError> {
        if self.eat(c) {
            Ok(())
        } else {
            match self.peek() {
                Some(found) => self.error(format!("expected `{c}`, found `{found}`")),
                None => self.error(format!("expected `{c}`, found the end of the file")),
            }
        }
    }

    fn skip_spaces(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some('#') {
            while !matches!(self.peek(), None | Some('\n')) {
                self.bump();
            }
        }
    }

    /// Spaces, comments and newlines, as between table entries or array items.
    fn skip_blank_lines(&mut self) {
        loop {
            self.skip_spaces();
            self.skip_comment();
            if !(self.eat('\n') || self.eat('\r')) {
                return;
            }
        }
    }

    fn end_of_line(&mut self) -> Result<(), ParseError> {
        self.skip_spaces();
        self.skip_comment();
        self.eat('\r');
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.bump();
                Ok(())
            }
            Some(found) => self.error(format!("expected the end of the line, found `{found}`")),
        }
    }

    fn key_path(&mut self) -> Result<Vec<String>, ParseError> {
        let mut path = vec![self.key()?];
        loop {
            self.skip_spaces();
            if !self.eat('.') {
                return Ok(path);
            }
            self.skip_spaces();
            path.push(self.key()?);
        }
    }

    fn key(&mut self) -> Result<String, ParseError> {
        match self.peek() {
            Some('"') => {
                self.bump();
                self.basic_string()
            }
            Some('\'') => {
                self.bump();
                self.literal_string()
            }
            _ => {
                let start = self.at;
                while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    self.bump();
                }
                if self.at == start {
                    return match self.peek() {
                        Some(found) => self.error(format!("expected a key, found `{found}`")),
                        None => self.error("expected a key, found the end of the file"),
                    };
                }
                Ok(self.chars[start..self.at].iter().collect())
            }
        }
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        if self.starts_with("\"\"\"") {
            self.at += 3;
            return self.multiline_basic_string().map(Value::String);
        }
        if self.starts_with("'''") {
            self.at += 3;
            return self.multiline_literal_string().map(Value::String);
        }
        match self.peek() {
            Some('"') => {
                self.bump();
                self.basic_string().map(Value::String)
            }
            Some('\'') => {
                self.bump();
                self.literal_string().map(Value::String)
            }
            Some('[') => {
                self.bump();
                self.array()
            }
            Some('{') => {
                self.bump();
                self.inline_table()
            }
            Some(_) => self.bare_value(),
            None => self.error("expected a value, found the end of the file"),
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), ParseError> {
        let Some(c) = self.bump() else {
            return self.error("unterminated escape");
        };
        let unicode = |parser: &mut Self, digits: usize| -> Result<char, ParseError> {
            let mut code = 0u32;
            for _ in 0..digits {
                let Some(digit) = parser.bump().and_then(|d| d.to_digit(16)) else {
                    return parser.error("bad unicode escape");
                };
                code = code * 16 + digit;
            }
            match char::from_u32(code) {
                Some(c) => Ok(c),
                None => parser.error("unicode escape is not a scalar value"),
            }
        };
        let decoded = match c {
            'b' => '\u{8}',
            't' => '\t',
            'n' => '\n',
            'f' => '\u{c}',
            'r' => '\r',
            'e' => '\u{1b}',
            '"' => '"',
            '\\' => '\\',
            'u' => unicode(self, 4)?,
            'U' => unicode(self, 8)?,
            other => return self.error(format!("unknown escape `\\{other}`")),
        };
        out.push(decoded);
        Ok(())
    }

    fn basic_string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        loop {
            if matches!(self.peek(), None | Some('\n')) {
                return self.error("unterminated string");
            }
            match self.bump() {
                None => return self.error("unterminated string"),
                Some('"') => return Ok(out),
                Some('\\') => self.escape(&mut out)?,
                Some(c) => out.push(c),
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        loop {
            if matches!(self.peek(), None | Some('\n')) {
                return self.error("unterminated string");
            }
            match self.bump() {
                None => return self.error("unterminated string"),
                Some('\'') => return Ok(out),
                Some(c) => out.push(c),
            }
        }
    }

    fn multiline_basic_string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        self.eat('\r');
        self.eat('\n');
        loop {
            if self.starts_with("\"\"\"") {
                self.at += 3;
                return Ok(out);
            }
            match self.bump() {
                None => return self.error("unterminated string"),
                Some('\\') if matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) => {
                    while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                        self.bump();
                    }
                }
                Some('\\') => self.escape(&mut out)?,
                Some(c) => out.push(c),
            }
        }
    }

    fn multiline_literal_string(&mut self) -> Result<String, ParseError> {
        let mut out = String::new();
        self.eat('\r');
        self.eat('\n');
        loop {
            if self.starts_with("'''") {
                self.at += 3;
                return Ok(out);
            }
            match self.bump() {
                None => return self.error("unterminated string"),
                Some(c) => out.push(c),
            }
        }
    }

    fn array(&mut self) -> Result<Value, ParseError> {
        let mut items = Vec::new();
        loop {
            self.skip_blank_lines();
            if self.eat(']') {
                return Ok(Value::Array(items));
            }
            items.push(self.value()?);
            self.skip_blank_lines();
            if self.eat(']') {
                return Ok(Value::Array(items));
            }
            self.expect(',')?;
        }
    }

    fn inline_table(&mut self) -> Result<Value, ParseError> {
        let mut entries = Vec::new();
        self.skip_spaces();
        if self.eat('}') {
            return Ok(Value::Table(entries));
        }
        loop {
            self.skip_spaces();
            let path = self.key_path()?;
            self.skip_spaces();
            self.expect('=')?;
            self.skip_spaces();
            let value = self.value()?;
            entries.push((path.join("."), value));
            self.skip_spaces();
            if self.eat('}') {
                return Ok(Value::Table(entries));
            }
            self.expect(',')?;
        }
    }

    /// An integer, a boolean, or a value `cs` keeps as text (a float or a date).
    fn bare_value(&mut self) -> Result<Value, ParseError> {
        let start = self.at;
        while matches!(self.peek(), Some(c) if !matches!(c, ',' | ']' | '}' | '#' | ' ' | '\t' | '\n' | '\r'))
        {
            self.bump();
        }
        let text: String = self.chars[start..self.at].iter().collect();
        let text = text.as_str();
        if text.is_empty() {
            return self.error("expected a value");
        }
        Ok(match text {
            "true" => Value::Boolean(true),
            "false" => Value::Boolean(false),
            _ => match parse_integer(text) {
                Some(n) => Value::Integer(n),
                None => Value::Other(text.to_owned()),
            },
        })
    }
}

fn parse_integer(text: &str) -> Option<i64> {
    let (negative, digits) = match text.as_bytes().first()? {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let value: i64 = digits.replace('_', "").parse().ok()?;
    Some(if negative { -value } else { value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_keys_and_values() {
        let doc = parse(
            r#"
# a comment
[package]
name = "demo" # trailing
version = '0.1.0'
edition = "2021"

[package.metadata.clean-slate]
grants = [
    "Console", # first
    "Spawn",
]
heap-pages = 1_024
debug = true
ratio = 1.5

[dependencies]
clean-slate-runtime = { path = "C:/sdk dir/runtime", default-features = false }
other.git = "https://example.test/x"

[[bin]]
name = "x"
"#,
        )
        .unwrap();
        assert_eq!(
            doc.get("package", "name"),
            Some(&Value::String("demo".into()))
        );
        assert_eq!(
            doc.get("package", "version"),
            Some(&Value::String("0.1.0".into()))
        );
        assert_eq!(
            doc.get("package.metadata.clean-slate", "grants"),
            Some(&Value::Array(vec![
                Value::String("Console".into()),
                Value::String("Spawn".into())
            ]))
        );
        assert_eq!(
            doc.get("package.metadata.clean-slate", "heap-pages"),
            Some(&Value::Integer(1024))
        );
        assert_eq!(
            doc.get("package.metadata.clean-slate", "debug"),
            Some(&Value::Boolean(true))
        );
        assert_eq!(
            doc.get("package.metadata.clean-slate", "ratio"),
            Some(&Value::Other("1.5".into()))
        );
        let runtime = doc.get("dependencies", "clean-slate-runtime").unwrap();
        assert_eq!(
            runtime.get("path"),
            Some(&Value::String("C:/sdk dir/runtime".into()))
        );
        assert_eq!(
            runtime.get("default-features"),
            Some(&Value::Boolean(false))
        );
        assert_eq!(
            doc.get("dependencies.other", "git"),
            Some(&Value::String("https://example.test/x".into()))
        );
        assert!(doc.has_table("bin"));
        assert!(!doc.has_table("workspace"));
    }

    #[test]
    fn strings_unescape() {
        let doc = parse(
            "a = \"q\\\"b\\\\s\\u00e9\"\nb = \"\"\"\nline\\\n   two\"\"\"\nc = '''raw\\n'''\n",
        )
        .unwrap();
        assert_eq!(
            doc.get("", "a"),
            Some(&Value::String("q\"b\\s\u{e9}".into()))
        );
        assert_eq!(doc.get("", "b"), Some(&Value::String("linetwo".into())));
        assert_eq!(doc.get("", "c"), Some(&Value::String("raw\\n".into())));
    }

    #[test]
    fn crlf_line_endings() {
        let doc = parse("[toolchain]\r\nchannel = \"1.89.0\"\r\n").unwrap();
        assert_eq!(
            doc.get("toolchain", "channel"),
            Some(&Value::String("1.89.0".into()))
        );
    }

    #[test]
    fn errors_name_the_line() {
        let err = parse("[package]\nname = \"demo\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("unterminated string"), "{err}");
        let err = parse("a = 1 b\n").unwrap_err();
        assert_eq!(
            err.to_string(),
            "line 1: expected the end of the line, found `b`"
        );
        assert!(parse("[a\n").is_err());
        assert!(parse("= 1\n").is_err());
    }

    #[test]
    fn integers() {
        assert_eq!(parse_integer("-12"), Some(-12));
        assert_eq!(parse_integer("+3_0"), Some(30));
        assert_eq!(parse_integer("1__0"), None);
        assert_eq!(parse_integer("_1"), None);
        assert_eq!(parse_integer("0x10"), None);
    }
}
