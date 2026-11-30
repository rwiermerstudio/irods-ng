use crate::GenQueryError;

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Keywords
    Select,
    Distinct,
    Where,
    And,
    Or,
    Not,
    Like,
    In,
    Between,
    Is,
    Null,
    True,
    False,
    Cast,
    As,
    Count,
    Sum,
    Min,
    Max,
    Avg,
    Group,
    By,
    Order,
    Asc,
    Desc,
    Limit,
    Offset,
    Fetch,
    First,
    Next,
    Row,
    Rows,
    Only,

    // Identifiers & literals
    Ident(String),
    StringLit(String),
    IntLit(i64),
    FloatLit(f64),

    // Operators & punctuation
    LParen,
    RParen,
    Comma,
    Star,
    Minus,
    Eq,
    Ne, // != or <>
    Lt,
    Le,
    Gt,
    Ge,

    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub pos: usize,
}

pub fn tokenize(input: &str) -> Result<Vec<Token>, GenQueryError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Reject SQL comments explicitly
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            return Err(GenQueryError::LexError {
                pos: i,
                message: "SQL line comments ('--') are not allowed".into(),
            });
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            return Err(GenQueryError::LexError {
                pos: i,
                message: "SQL block comments ('/*') are not allowed".into(),
            });
        }

        // Reject semicolons / stacked queries explicitly
        if b == b';' {
            return Err(GenQueryError::LexError {
                pos: i,
                message: "semicolons and stacked queries are not allowed".into(),
            });
        }

        // Single-quoted string literal with SQL '' escaping
        if b == b'\'' {
            let start = i;
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < len {
                let ch = input[i..].chars().next().unwrap();
                if ch == '\0' {
                    return Err(GenQueryError::LexError {
                        pos: i,
                        message: "NUL byte ('\\0') is not allowed in string literal".into(),
                    });
                }
                if ch == '\'' {
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        val.push('\'');
                        i += 1;
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(GenQueryError::LexError {
                    pos: start,
                    message: "unterminated string literal".into(),
                });
            }
            tokens.push(Token {
                kind: TokenKind::StringLit(val),
                pos: start,
            });
            continue;
        }

        // Numeric literal (int or float)
        if b.is_ascii_digit() {
            let start = i;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let mut is_float = false;
            if i < len && bytes[i] == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let slice = &input[start..i];
            if is_float {
                let f = slice.parse::<f64>().map_err(|_| GenQueryError::LexError {
                    pos: start,
                    message: format!("invalid float literal '{slice}'"),
                })?;
                if !f.is_finite() {
                    return Err(GenQueryError::LexError {
                        pos: start,
                        message: format!("non-finite float literal '{slice}'"),
                    });
                }
                tokens.push(Token {
                    kind: TokenKind::FloatLit(f),
                    pos: start,
                });
            } else {
                let n = slice.parse::<i64>().map_err(|_| GenQueryError::LexError {
                    pos: start,
                    message: format!("invalid integer literal '{slice}'"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::IntLit(n),
                    pos: start,
                });
            }
            continue;
        }

        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let raw = &input[start..i];
            let upper = raw.to_ascii_uppercase();
            let kind = match upper.as_str() {
                "SELECT" => TokenKind::Select,
                "DISTINCT" => TokenKind::Distinct,
                "WHERE" => TokenKind::Where,
                "AND" => TokenKind::And,
                "OR" => TokenKind::Or,
                "NOT" => TokenKind::Not,
                "LIKE" => TokenKind::Like,
                "IN" => TokenKind::In,
                "BETWEEN" => TokenKind::Between,
                "IS" => TokenKind::Is,
                "NULL" => TokenKind::Null,
                "TRUE" => TokenKind::True,
                "FALSE" => TokenKind::False,
                "CAST" => TokenKind::Cast,
                "AS" => TokenKind::As,
                "COUNT" => TokenKind::Count,
                "SUM" => TokenKind::Sum,
                "MIN" => TokenKind::Min,
                "MAX" => TokenKind::Max,
                "AVG" => TokenKind::Avg,
                "GROUP" => TokenKind::Group,
                "BY" => TokenKind::By,
                "ORDER" => TokenKind::Order,
                "ASC" => TokenKind::Asc,
                "DESC" => TokenKind::Desc,
                "LIMIT" => TokenKind::Limit,
                "OFFSET" => TokenKind::Offset,
                "FETCH" => TokenKind::Fetch,
                "FIRST" => TokenKind::First,
                "NEXT" => TokenKind::Next,
                "ROW" => TokenKind::Row,
                "ROWS" => TokenKind::Rows,
                "ONLY" => TokenKind::Only,
                _ => TokenKind::Ident(upper),
            };
            tokens.push(Token { kind, pos: start });
            continue;
        }

        // Operators & punctuation
        let start = i;
        match b {
            b'(' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    pos: start,
                });
            }
            b')' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    pos: start,
                });
            }
            b',' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    pos: start,
                });
            }
            b'*' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Star,
                    pos: start,
                });
            }
            b'-' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    pos: start,
                });
            }
            b'=' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    pos: start,
                });
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                i += 2;
                tokens.push(Token {
                    kind: TokenKind::Ne,
                    pos: start,
                });
            }
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::Le,
                        pos: start,
                    });
                } else if i + 1 < len && bytes[i + 1] == b'>' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::Ne,
                        pos: start,
                    });
                } else {
                    i += 1;
                    tokens.push(Token {
                        kind: TokenKind::Lt,
                        pos: start,
                    });
                }
            }
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::Ge,
                        pos: start,
                    });
                } else {
                    i += 1;
                    tokens.push(Token {
                        kind: TokenKind::Gt,
                        pos: start,
                    });
                }
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                return Err(GenQueryError::LexError {
                    pos: start,
                    message: format!("unexpected character '{ch}'"),
                });
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        pos: len,
    });
    Ok(tokens)
}
