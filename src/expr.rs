//! Expression language for ACL rules.
//!
//! This is a self-contained parser, type checker and evaluator for the subset
//! of [expr-lang](https://expr-lang.org) used by Hysteria ACL rules. It is
//! intentionally not a general-purpose implementation; see the notes at the
//! bottom of this file for the supported syntax and the known differences.
//!
//! The public entry point is [`CompiledExpr::compile`], which resolves
//! identifiers and member accesses at compile time, checks that the result is a
//! boolean expression, and compiles matcher calls (`domain`, `suffix`, `cidr`,
//! `geoip`, `geosite`, `legacy`) through a [`MatcherFactory`] so they are built
//! once and shared by all evaluations. Runtime errors (for example `int("x")`)
//! are treated as "no match" by [`CompiledExpr::eval`].
//!
//! # Supported syntax
//!
//! - Literals: booleans, integers (decimal / `0x` hex), floats, strings
//!   (double-quoted, single-quoted, backtick raw strings), `nil`, lists
//!   (`[a, b]`), maps (`{"k": v}`) and integer ranges (`1..5`, inclusive).
//! - Variables: `proto`, `dst` (`host`, `port`, `ipv4`, `ipv6`), `auth.id`,
//!   `client` (`ip`, `port`), `$env` (the whole environment), and `let`
//!   bindings.
//! - Optional chaining: `client?.ip` and `??` (nil coalescing).
//! - Operators: `||`/`or`, `&&`/`and`, `!`/`not`, `== != < <= > >=`, `in`,
//!   `not in`, `+ - * / % ** ^`, `..`, `?:`, `? :`, `|` (pipe), `matches`,
//!   `contains`, `startsWith`, `endsWith` (also as `not ...`).
//! - Calls: matcher functions (`domain`, `suffix`, `cidr`, `geoip`, `geosite`,
//!   `legacy`) with one argument (match the destination) or two arguments (the
//!   pattern must be a string literal; the second argument is a string, `dst`
//!   or `$env`), plus the builtin functions listed in [`BUILTINS`].
//! - Method-call syntax for builtins: `dst.host.endsWith(".cn")`,
//!   `auth.id.lower()`, `"a,b".split(",")`.
//!
//! # Not supported
//!
//! - Closures / predicates (`all`, `any`, `filter`, `map`, `reduce`, ...), `#`
//!   and `$` predicate variables.
//! - `if cond { ... } else { ... }` conditional expressions.
//! - Time-based builtins (`now`, `date`, `duration`, `timezone`) are disabled on
//!   purpose, because ACL results are cached and must be deterministic.
//! - Arbitrary method calls on environment structs, map indexing with
//!   non-string keys, and user-defined functions.
//! - `matches` uses Rust's `regex` crate (RE2-like, unanchored) instead of Go's
//!   `regexp`; the common subset behaves identically.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use regex::Regex;

/// The host information a matcher is evaluated against.
///
/// `name` is the normalized destination host (lower-cased, trailing dots
/// removed; it may be an IP literal). `ipv4`/`ipv6` are the resolved
/// addresses, if any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostInfo {
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl HostInfo {
    /// Build host info from an IP literal. Both `name` and the matching IP
    /// field are filled in, mirroring upstream `hostInfoFromString`.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self {
                name: v4.to_string(),
                ipv4: Some(v4),
                ipv6: None,
            },
            IpAddr::V6(v6) => Self {
                name: v6.to_string(),
                ipv4: None,
                ipv6: Some(v6),
            },
        }
    }

    /// Build host info from a string: IP literals fill the IP field, anything
    /// else is treated as a domain name.
    pub fn from_string(s: &str) -> Self {
        let s = s.trim();
        if let Ok(ip) = s.parse::<IpAddr>() {
            let mut info = Self::from_ip(ip);
            // Keep the original literal for the name, like upstream.
            info.name = s.to_owned();
            return info;
        }
        Self {
            name: normalize_host(s),
            ipv4: None,
            ipv6: None,
        }
    }
}

/// Lower-case a host and strip trailing dots.
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The request fields available to an ACL expression.
#[derive(Clone, Debug, Default)]
pub struct RequestEnv {
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub auth_id: String,
    pub client_ip: Option<IpAddr>,
    pub client_port: u16,
}

impl RequestEnv {
    /// Host information for the destination of this request.
    pub fn host_info(&self) -> HostInfo {
        HostInfo {
            name: self.host.clone(),
            ipv4: self.ipv4,
            ipv6: self.ipv6,
        }
    }

    /// `client.ip` as a string (empty when unknown). IPv4-mapped IPv6
    /// addresses are unmapped, matching upstream `clientAddrPort`.
    pub fn client_ip_string(&self) -> String {
        match self.client_ip {
            Some(ip) => ip.to_canonical().to_string(),
            None => String::new(),
        }
    }

    /// `dst.ipv4` as a string (empty when not resolved).
    pub fn ipv4_string(&self) -> String {
        self.ipv4.map(|ip| ip.to_string()).unwrap_or_default()
    }

    /// `dst.ipv6` as a string (empty when not resolved).
    pub fn ipv6_string(&self) -> String {
        self.ipv6.map(|ip| ip.to_string()).unwrap_or_default()
    }
}

/// Matcher function names supported in expressions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MatcherKind {
    Domain,
    Suffix,
    Cidr,
    GeoIp,
    GeoSite,
    Legacy,
}

impl MatcherKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Suffix => "suffix",
            Self::Cidr => "cidr",
            Self::GeoIp => "geoip",
            Self::GeoSite => "geosite",
            Self::Legacy => "legacy",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "domain" => Some(Self::Domain),
            "suffix" => Some(Self::Suffix),
            "cidr" => Some(Self::Cidr),
            "geoip" => Some(Self::GeoIp),
            "geosite" => Some(Self::GeoSite),
            "legacy" => Some(Self::Legacy),
            _ => None,
        }
    }
}

/// A compiled host matcher.
pub trait Matcher: Send + Sync {
    fn matches(&self, host: &HostInfo) -> bool;
}

/// Shared reference to a compiled host matcher.
pub type MatcherRef = Arc<dyn Matcher>;

/// Builds matchers during expression compilation. Implementations are expected
/// to cache compiled matchers so rules sharing a pattern share one instance.
pub trait MatcherFactory {
    fn compile_matcher(&mut self, kind: MatcherKind, pattern: &str) -> Result<MatcherRef, String>;
}

/// A compiled boolean ACL expression.
#[derive(Clone)]
pub struct CompiledExpr {
    root: Expr,
    always_true: bool,
}

impl fmt::Debug for CompiledExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledExpr")
            .field("always_true", &self.always_true)
            .finish_non_exhaustive()
    }
}

impl CompiledExpr {
    /// Compile an expression. `factory` compiles and caches matcher calls.
    pub fn compile(src: &str, factory: &mut dyn MatcherFactory) -> Result<Self, String> {
        let mut parser = Parser::new(src)?;
        let raw = parser.parse()?;
        let mut checker = Checker {
            factory,
            scopes: Vec::new(),
        };
        let (root, ty) = checker.check(raw)?;
        match ty {
            Type::Bool | Type::Any => {}
            other => return Err(format!("expected bool, but got {}", other.name())),
        }
        let always_true = matches!(root, Expr::Lit(Value::Bool(true)));
        Ok(Self { root, always_true })
    }

    /// True when the expression is the literal `true`.
    pub fn is_always_true(&self) -> bool {
        self.always_true
    }

    /// Evaluate the expression. Any runtime error counts as "no match".
    pub fn eval(&self, env: &RequestEnv) -> bool {
        matches!(self.eval_result(env), Ok(true))
    }

    /// Evaluate the expression, returning runtime errors to the caller.
    pub fn eval_result(&self, env: &RequestEnv) -> Result<bool, String> {
        let mut ctx = EvalCtx {
            env,
            scopes: Vec::new(),
        };
        match eval(&self.root, &mut ctx)? {
            Value::Bool(b) => Ok(b),
            other => Err(format!("expression did not evaluate to a bool: {other:?}")),
        }
    }
}

/// Names of the supported builtin functions (for documentation and tests).
pub const BUILTINS: &[&str] = &[
    "len",
    "type",
    "abs",
    "ceil",
    "floor",
    "round",
    "int",
    "float",
    "string",
    "trim",
    "trimPrefix",
    "trimSuffix",
    "upper",
    "lower",
    "split",
    "splitAfter",
    "replace",
    "repeat",
    "join",
    "indexOf",
    "lastIndexOf",
    "hasPrefix",
    "hasSuffix",
    "startsWith",
    "endsWith",
    "contains",
    "matches",
    "min",
    "max",
    "sum",
    "mean",
    "median",
    "first",
    "last",
    "get",
    "take",
    "keys",
    "values",
    "reverse",
    "uniq",
    "concat",
    "flatten",
    "sort",
    "toJSON",
    "fromJSON",
    "toBase64",
    "fromBase64",
];

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Int(i64),
    Float(f64),
    Str(String),
    Ident(String),
    True,
    False,
    Nil,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Semi,
    Dot,
    QuestionDot,
    Question,
    QuestionQuestion,
    Pipe,
    Assign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Pow,
    Bang,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Range,
    AndAnd,
    OrOr,
    Let,
    In,
    Not,
    And,
    Or,
    Matches,
    Contains,
    StartsWith,
    EndsWith,
    Eof,
}

impl Tok {
    fn describe(&self) -> String {
        match self {
            Tok::Int(v) => format!("{v}"),
            Tok::Float(v) => format!("{v}"),
            Tok::Str(_) => "string".into(),
            Tok::Ident(v) => format!("name {v}"),
            Tok::True => "true".into(),
            Tok::False => "false".into(),
            Tok::Nil => "nil".into(),
            Tok::LParen => "(".into(),
            Tok::RParen => ")".into(),
            Tok::LBracket => "[".into(),
            Tok::RBracket => "]".into(),
            Tok::LBrace => "{".into(),
            Tok::RBrace => "}".into(),
            Tok::Comma => ",".into(),
            Tok::Colon => ":".into(),
            Tok::Semi => ";".into(),
            Tok::Dot => ".".into(),
            Tok::QuestionDot => "?.".into(),
            Tok::Question => "?".into(),
            Tok::QuestionQuestion => "??".into(),
            Tok::Pipe => "|".into(),
            Tok::Assign => "=".into(),
            Tok::Plus => "+".into(),
            Tok::Minus => "-".into(),
            Tok::Star => "*".into(),
            Tok::Slash => "/".into(),
            Tok::Percent => "%".into(),
            Tok::Pow => "**".into(),
            Tok::Bang => "!".into(),
            Tok::Eq => "==".into(),
            Tok::Ne => "!=".into(),
            Tok::Lt => "<".into(),
            Tok::Le => "<=".into(),
            Tok::Gt => ">".into(),
            Tok::Ge => ">=".into(),
            Tok::Range => "..".into(),
            Tok::AndAnd => "&&".into(),
            Tok::OrOr => "||".into(),
            Tok::Let => "let".into(),
            Tok::In => "in".into(),
            Tok::Not => "not".into(),
            Tok::And => "and".into(),
            Tok::Or => "or".into(),
            Tok::Matches => "matches".into(),
            Tok::Contains => "contains".into(),
            Tok::StartsWith => "startsWith".into(),
            Tok::EndsWith => "endsWith".into(),
            Tok::Eof => "end of expression".into(),
        }
    }
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
}

impl Lexer {
    fn new(src: &str) -> Self {
        Self {
            chars: src.chars().collect(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn tokens(mut self) -> Result<Vec<Tok>, String> {
        let mut out = Vec::new();
        loop {
            while self.peek().is_some_and(char::is_whitespace) {
                self.pos += 1;
            }
            let Some(c) = self.peek() else {
                out.push(Tok::Eof);
                return Ok(out);
            };
            match c {
                '(' => {
                    self.pos += 1;
                    out.push(Tok::LParen);
                }
                ')' => {
                    self.pos += 1;
                    out.push(Tok::RParen);
                }
                '[' => {
                    self.pos += 1;
                    out.push(Tok::LBracket);
                }
                ']' => {
                    self.pos += 1;
                    out.push(Tok::RBracket);
                }
                '{' => {
                    self.pos += 1;
                    out.push(Tok::LBrace);
                }
                '}' => {
                    self.pos += 1;
                    out.push(Tok::RBrace);
                }
                ',' => {
                    self.pos += 1;
                    out.push(Tok::Comma);
                }
                ';' => {
                    self.pos += 1;
                    out.push(Tok::Semi);
                }
                '+' => {
                    self.pos += 1;
                    out.push(Tok::Plus);
                }
                '-' => {
                    self.pos += 1;
                    out.push(Tok::Minus);
                }
                '*' => {
                    if self.peek_at(1) == Some('*') {
                        self.pos += 2;
                        out.push(Tok::Pow);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Star);
                    }
                }
                '/' => {
                    self.pos += 1;
                    out.push(Tok::Slash);
                }
                '%' => {
                    self.pos += 1;
                    out.push(Tok::Percent);
                }
                '^' => {
                    self.pos += 1;
                    out.push(Tok::Pow);
                }
                '!' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        out.push(Tok::Ne);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Bang);
                    }
                }
                '=' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        out.push(Tok::Eq);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Assign);
                    }
                }
                '<' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        out.push(Tok::Le);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Lt);
                    }
                }
                '>' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        out.push(Tok::Ge);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Gt);
                    }
                }
                '&' => {
                    if self.peek_at(1) == Some('&') {
                        self.pos += 2;
                        out.push(Tok::AndAnd);
                    } else {
                        return Err("unexpected token &".into());
                    }
                }
                '|' => {
                    if self.peek_at(1) == Some('|') {
                        self.pos += 2;
                        out.push(Tok::OrOr);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Pipe);
                    }
                }
                '?' => {
                    if self.peek_at(1) == Some('.') {
                        self.pos += 2;
                        out.push(Tok::QuestionDot);
                    } else if self.peek_at(1) == Some('?') {
                        self.pos += 2;
                        out.push(Tok::QuestionQuestion);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Question);
                    }
                }
                ':' => {
                    self.pos += 1;
                    out.push(Tok::Colon);
                }
                '.' => {
                    if self.peek_at(1) == Some('.') {
                        self.pos += 2;
                        out.push(Tok::Range);
                    } else {
                        self.pos += 1;
                        out.push(Tok::Dot);
                    }
                }
                '"' | '\'' => {
                    let s = self.lex_string(c)?;
                    out.push(Tok::Str(s));
                }
                '`' => {
                    self.pos += 1;
                    let mut s = String::new();
                    loop {
                        match self.bump() {
                            Some('`') => break,
                            Some(ch) => s.push(ch),
                            None => return Err("unterminated string literal".into()),
                        }
                    }
                    out.push(Tok::Str(s));
                }
                c if c.is_ascii_digit() => {
                    out.push(self.lex_number()?);
                }
                c if is_ident_start(c) => {
                    let mut s = String::new();
                    while let Some(ch) = self.peek() {
                        if is_ident_continue(ch) {
                            s.push(ch);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(match s.as_str() {
                        "true" => Tok::True,
                        "false" => Tok::False,
                        "nil" => Tok::Nil,
                        "let" => Tok::Let,
                        "in" => Tok::In,
                        "not" => Tok::Not,
                        "and" => Tok::And,
                        "or" => Tok::Or,
                        "matches" => Tok::Matches,
                        "contains" => Tok::Contains,
                        "startsWith" => Tok::StartsWith,
                        "endsWith" => Tok::EndsWith,
                        _ => Tok::Ident(s),
                    });
                }
                other => return Err(format!("unexpected character {other:?}")),
            }
        }
    }

    fn lex_string(&mut self, quote: char) -> Result<String, String> {
        self.pos += 1;
        let mut s = String::new();
        loop {
            let Some(c) = self.bump() else {
                return Err("unterminated string literal".into());
            };
            if c == quote {
                return Ok(s);
            }
            if c != '\\' {
                s.push(c);
                continue;
            }
            let Some(esc) = self.bump() else {
                return Err("unterminated string literal".into());
            };
            match esc {
                'n' => s.push('\n'),
                'r' => s.push('\r'),
                't' => s.push('\t'),
                '\\' => s.push('\\'),
                '\'' => s.push('\''),
                '"' => s.push('"'),
                '0' => s.push('\0'),
                'x' => {
                    let hi = self
                        .bump()
                        .and_then(|c| c.to_digit(16))
                        .ok_or("invalid escape sequence")?;
                    let lo = self
                        .bump()
                        .and_then(|c| c.to_digit(16))
                        .ok_or("invalid escape sequence")?;
                    s.push(char::from_u32(hi * 16 + lo).ok_or("invalid escape sequence")?);
                }
                'u' => {
                    let mut code = 0u32;
                    for _ in 0..4 {
                        let d = self
                            .bump()
                            .and_then(|c| c.to_digit(16))
                            .ok_or("invalid escape sequence")?;
                        code = code * 16 + d;
                    }
                    s.push(char::from_u32(code).ok_or("invalid escape sequence")?);
                }
                other => return Err(format!("invalid escape sequence \\{other}")),
            }
        }
    }

    fn lex_number(&mut self) -> Result<Tok, String> {
        let start = self.pos;
        let mut text = String::new();
        if self.peek() == Some('0') && matches!(self.peek_at(1), Some('x' | 'X')) {
            self.pos += 2;
            while let Some(c) = self.peek() {
                if c.is_ascii_hexdigit() || c == '_' {
                    if c != '_' {
                        text.push(c);
                    }
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if text.is_empty() {
                return Err("invalid number literal".into());
            }
            let v = i64::from_str_radix(&text, 16).map_err(|_| "invalid number literal")?;
            return Ok(Tok::Int(v));
        }
        let mut is_float = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                text.push(c);
                self.pos += 1;
            } else if c == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        // A single dot followed by a digit is a float; ".." is the range
        // operator and must not be consumed here.
        if self.peek() == Some('.')
            && self.peek_at(1) != Some('.')
            && self.peek_at(1).is_some_and(|c| c.is_ascii_digit())
        {
            is_float = true;
            text.push('.');
            self.pos += 1;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    text.push(c);
                    self.pos += 1;
                } else if c == '_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            let save = self.pos;
            let mut exp = String::new();
            exp.push('e');
            self.pos += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                exp.push(self.bump().unwrap());
            }
            let mut digits = 0;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    exp.push(c);
                    self.pos += 1;
                    digits += 1;
                } else {
                    break;
                }
            }
            if digits == 0 {
                self.pos = save;
            } else {
                is_float = true;
                text.push_str(&exp);
            }
        }
        if is_float {
            let v: f64 = text.parse().map_err(|_| "invalid number literal")?;
            return Ok(Tok::Float(v));
        }
        let v: i64 = text.parse().map_err(|_| {
            format!(
                "invalid number literal {}",
                self.chars[start..self.pos].iter().collect::<String>()
            )
        })?;
        Ok(Tok::Int(v))
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == '$'
}

fn is_ident_continue(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnOp {
    Not,
    Neg,
    Pos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Matches,
    Contains,
    StartsWith,
    EndsWith,
    Range,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Coalesce,
}

#[derive(Clone)]
enum Expr {
    Lit(Value),
    List(Vec<Expr>),
    Map(Vec<(String, Expr)>),
    Ident(String),
    Root(Root),
    Var(String),
    Member {
        target: Box<Expr>,
        field: String,
        optional: bool,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
        optional: bool,
    },
    Slice {
        target: Box<Expr>,
        from: Option<Box<Expr>>,
        to: Option<Box<Expr>>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    MethodCall {
        target: Box<Expr>,
        name: String,
        args: Vec<Expr>,
        regex: Option<Arc<Regex>>,
    },
    Builtin {
        name: String,
        args: Vec<Expr>,
        regex: Option<Arc<Regex>>,
    },
    Matcher {
        matcher: MatcherRef,
        arg: Option<Box<Expr>>,
    },
    Unary {
        op: UnOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
        regex: Option<Arc<Regex>>,
    },
    Ternary {
        cond: Box<Expr>,
        then: Box<Expr>,
        otherwise: Box<Expr>,
    },
    Elvis {
        cond: Box<Expr>,
        otherwise: Box<Expr>,
    },
    Let {
        name: String,
        value: Box<Expr>,
        body: Box<Expr>,
    },
    Seq(Vec<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Root {
    Proto,
    Dst,
    Auth,
    Client,
    Env,
}

#[derive(Clone, Debug)]
enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Range(i64, i64),
    Map(Vec<(String, Value)>),
    Dst,
    Auth,
    Client,
    Env,
}

impl Value {
    fn type_name(&self) -> &'static str {
        match self {
            Value::Nil => "nil",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "string",
            Value::List(_) | Value::Range(..) => "array",
            Value::Map(_) => "map",
            Value::Dst => "Dst",
            Value::Auth => "Auth",
            Value::Client => "Client",
            Value::Env => "Env",
        }
    }
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(src: &str) -> Result<Self, String> {
        let tokens = Lexer::new(src).tokens()?;
        Ok(Self { tokens, pos: 0 })
    }

    fn peek(&self) -> &Tok {
        self.tokens.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn peek_at(&self, offset: usize) -> &Tok {
        self.tokens.get(self.pos + offset).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn parse(&mut self) -> Result<Expr, String> {
        let expr = self.parse_sequence()?;
        if !matches!(self.peek(), Tok::Eof) {
            return Err(format!("unexpected token {}", self.peek().describe()));
        }
        Ok(expr)
    }

    fn parse_sequence(&mut self) -> Result<Expr, String> {
        let mut nodes = vec![self.parse_let_or_expr()?];
        while matches!(self.peek(), Tok::Semi) {
            self.bump();
            if matches!(self.peek(), Tok::Eof | Tok::RParen) {
                break;
            }
            nodes.push(self.parse_let_or_expr()?);
        }
        if nodes.len() == 1 {
            Ok(nodes.pop().unwrap())
        } else {
            Ok(Expr::Seq(nodes))
        }
    }

    fn parse_let_or_expr(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Tok::Let) {
            self.bump();
            let name = match self.bump() {
                Tok::Ident(name) => name,
                other => {
                    return Err(format!("expected variable name, got {}", other.describe()));
                }
            };
            if !matches!(self.bump(), Tok::Assign) {
                return Err("expected = after let variable".into());
            }
            let value = self.parse_expr(0)?;
            if !matches!(self.bump(), Tok::Semi) {
                return Err("expected ; after let value".into());
            }
            let body = self.parse_sequence()?;
            return Ok(Expr::Let {
                name,
                value: Box::new(value),
                body: Box::new(body),
            });
        }
        self.parse_expr(0)
    }

    fn binary_op(&self, offset: usize) -> Option<(BinOp, u16, bool)> {
        let tok = self.peek_at(offset);
        let (op, bp, right_assoc) = match tok {
            Tok::Or | Tok::OrOr => (BinOp::Or, 10, false),
            Tok::And | Tok::AndAnd => (BinOp::And, 15, false),
            Tok::Eq => (BinOp::Eq, 20, false),
            Tok::Ne => (BinOp::Ne, 20, false),
            Tok::Lt => (BinOp::Lt, 20, false),
            Tok::Le => (BinOp::Le, 20, false),
            Tok::Gt => (BinOp::Gt, 20, false),
            Tok::Ge => (BinOp::Ge, 20, false),
            Tok::In => (BinOp::In, 20, false),
            Tok::Matches => (BinOp::Matches, 20, false),
            Tok::Contains => (BinOp::Contains, 20, false),
            Tok::StartsWith => (BinOp::StartsWith, 20, false),
            Tok::EndsWith => (BinOp::EndsWith, 20, false),
            Tok::Range => (BinOp::Range, 25, false),
            Tok::Plus => (BinOp::Add, 30, false),
            Tok::Minus => (BinOp::Sub, 30, false),
            Tok::Star => (BinOp::Mul, 60, false),
            Tok::Slash => (BinOp::Div, 60, false),
            Tok::Percent => (BinOp::Mod, 60, false),
            Tok::Pow => (BinOp::Pow, 100, true),
            Tok::QuestionQuestion => (BinOp::Coalesce, 500, false),
            _ => return None,
        };
        Some((op, bp, right_assoc))
    }

    fn parse_expr(&mut self, min_bp: u16) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            // Pipe: `a | f(b)` is sugar for `f(a, b)`.
            if matches!(self.peek(), Tok::Pipe) && min_bp == 0 {
                self.bump();
                let name = match self.bump() {
                    Tok::Ident(name) => name,
                    other => {
                        return Err(format!(
                            "expected function name after |, got {}",
                            other.describe()
                        ));
                    }
                };
                let mut args = vec![lhs];
                if matches!(self.peek(), Tok::LParen) {
                    args.extend(self.parse_args()?);
                }
                lhs = Expr::Call {
                    callee: Box::new(Expr::Ident(name)),
                    args,
                };
                continue;
            }
            let mut negate = false;
            let (op, bp, right_assoc) = if matches!(self.peek(), Tok::Not) {
                let Some((op, bp, right_assoc)) = self.binary_op(1) else {
                    break;
                };
                if !matches!(
                    op,
                    BinOp::In
                        | BinOp::Contains
                        | BinOp::Matches
                        | BinOp::StartsWith
                        | BinOp::EndsWith
                ) {
                    break;
                }
                negate = true;
                (op, bp, right_assoc)
            } else {
                let Some(found) = self.binary_op(0) else {
                    break;
                };
                found
            };
            if bp < min_bp {
                break;
            }
            if negate {
                self.bump();
            }
            self.bump();
            let rhs = self.parse_expr(if right_assoc { bp } else { bp + 1 })?;
            let mut node = Expr::Binary {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
                regex: None,
            };
            if negate {
                node = Expr::Unary {
                    op: UnOp::Not,
                    expr: Box::new(node),
                };
            }
            lhs = node;
        }
        if min_bp == 0 {
            while matches!(self.peek(), Tok::Question) {
                self.bump();
                if matches!(self.peek(), Tok::Colon) {
                    self.bump();
                    let otherwise = self.parse_expr(0)?;
                    lhs = Expr::Elvis {
                        cond: Box::new(lhs),
                        otherwise: Box::new(otherwise),
                    };
                } else {
                    let then = self.parse_expr(0)?;
                    if !matches!(self.bump(), Tok::Colon) {
                        return Err("expected : in conditional expression".into());
                    }
                    let otherwise = self.parse_expr(0)?;
                    lhs = Expr::Ternary {
                        cond: Box::new(lhs),
                        then: Box::new(then),
                        otherwise: Box::new(otherwise),
                    };
                }
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        let tok = self.peek().clone();
        match tok {
            Tok::Bang | Tok::Not => {
                self.bump();
                let operand = self.parse_expr(50)?;
                Ok(Expr::Unary {
                    op: UnOp::Not,
                    expr: Box::new(operand),
                })
            }
            Tok::Minus => {
                self.bump();
                let operand = self.parse_expr(90)?;
                Ok(Expr::Unary {
                    op: UnOp::Neg,
                    expr: Box::new(operand),
                })
            }
            Tok::Plus => {
                self.bump();
                let operand = self.parse_expr(90)?;
                Ok(Expr::Unary {
                    op: UnOp::Pos,
                    expr: Box::new(operand),
                })
            }
            _ => {
                let primary = self.parse_primary()?;
                self.parse_postfix(primary)
            }
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let tok = self.bump();
        match tok {
            Tok::Int(v) => Ok(Expr::Lit(Value::Int(v))),
            Tok::Float(v) => Ok(Expr::Lit(Value::Float(v))),
            Tok::Str(v) => Ok(Expr::Lit(Value::Str(v))),
            Tok::True => Ok(Expr::Lit(Value::Bool(true))),
            Tok::False => Ok(Expr::Lit(Value::Bool(false))),
            Tok::Nil => Ok(Expr::Lit(Value::Nil)),
            Tok::Ident(name) => Ok(Expr::Ident(name)),
            Tok::StartsWith => Ok(Expr::Ident("startsWith".into())),
            Tok::EndsWith => Ok(Expr::Ident("endsWith".into())),
            Tok::Contains => Ok(Expr::Ident("contains".into())),
            Tok::Matches => Ok(Expr::Ident("matches".into())),
            Tok::LParen => {
                let inner = self.parse_sequence()?;
                if !matches!(self.bump(), Tok::RParen) {
                    return Err(format!("expected ), got {}", self.peek().describe()));
                }
                Ok(inner)
            }
            Tok::LBracket => {
                let mut items = Vec::new();
                if matches!(self.peek(), Tok::RBracket) {
                    self.bump();
                    return Ok(Expr::List(items));
                }
                loop {
                    items.push(self.parse_expr(0)?);
                    match self.peek() {
                        Tok::Comma => {
                            self.bump();
                            if matches!(self.peek(), Tok::RBracket) {
                                self.bump();
                                break;
                            }
                        }
                        Tok::RBracket => {
                            self.bump();
                            break;
                        }
                        other => {
                            return Err(format!("expected , or ], got {}", other.describe()));
                        }
                    }
                }
                Ok(Expr::List(items))
            }
            Tok::LBrace => {
                let mut pairs = Vec::new();
                if matches!(self.peek(), Tok::RBrace) {
                    self.bump();
                    return Ok(Expr::Map(pairs));
                }
                loop {
                    let key = match self.bump() {
                        Tok::Str(s) => s,
                        Tok::Ident(s) => s,
                        Tok::Int(i) => i.to_string(),
                        other => {
                            return Err(format!("expected map key, got {}", other.describe()));
                        }
                    };
                    if !matches!(self.bump(), Tok::Colon) {
                        return Err("expected : in map literal".into());
                    }
                    let value = self.parse_expr(0)?;
                    pairs.push((key, value));
                    match self.peek() {
                        Tok::Comma => {
                            self.bump();
                            if matches!(self.peek(), Tok::RBrace) {
                                self.bump();
                                break;
                            }
                        }
                        Tok::RBrace => {
                            self.bump();
                            break;
                        }
                        other => {
                            return Err(format!("expected , or }}, got {}", other.describe()));
                        }
                    }
                }
                Ok(Expr::Map(pairs))
            }
            other => Err(format!("unexpected token {}", other.describe())),
        }
    }

    fn parse_postfix(&mut self, mut node: Expr) -> Result<Expr, String> {
        loop {
            match self.peek().clone() {
                Tok::Dot | Tok::QuestionDot => {
                    let optional = matches!(self.peek(), Tok::QuestionDot);
                    self.bump();
                    let field = self.expect_property_name()?;
                    if matches!(self.peek(), Tok::LParen) {
                        let args = self.parse_args()?;
                        node = Expr::Call {
                            callee: Box::new(Expr::Member {
                                target: Box::new(node),
                                field,
                                optional,
                            }),
                            args,
                        };
                    } else {
                        node = Expr::Member {
                            target: Box::new(node),
                            field,
                            optional,
                        };
                    }
                }
                Tok::LBracket => {
                    self.bump();
                    if matches!(self.peek(), Tok::Colon) {
                        self.bump();
                        let to = if matches!(self.peek(), Tok::RBracket) {
                            None
                        } else {
                            Some(Box::new(self.parse_expr(0)?))
                        };
                        if !matches!(self.bump(), Tok::RBracket) {
                            return Err("expected ] in slice expression".into());
                        }
                        node = Expr::Slice {
                            target: Box::new(node),
                            from: None,
                            to,
                        };
                        continue;
                    }
                    let first = self.parse_expr(0)?;
                    if matches!(self.peek(), Tok::Colon) {
                        self.bump();
                        let to = if matches!(self.peek(), Tok::RBracket) {
                            None
                        } else {
                            Some(Box::new(self.parse_expr(0)?))
                        };
                        if !matches!(self.bump(), Tok::RBracket) {
                            return Err("expected ] in slice expression".into());
                        }
                        node = Expr::Slice {
                            target: Box::new(node),
                            from: Some(Box::new(first)),
                            to,
                        };
                    } else {
                        if !matches!(self.bump(), Tok::RBracket) {
                            return Err("expected ] after index".into());
                        }
                        node = Expr::Index {
                            target: Box::new(node),
                            index: Box::new(first),
                            optional: false,
                        };
                    }
                }
                Tok::LParen => {
                    let args = self.parse_args()?;
                    node = Expr::Call {
                        callee: Box::new(node),
                        args,
                    };
                }
                _ => return Ok(node),
            }
        }
    }

    fn expect_property_name(&mut self) -> Result<String, String> {
        let tok = self.bump();
        let name = match tok {
            Tok::Ident(name) => name,
            // Operators are valid method/property names in expr-lang.
            Tok::StartsWith => "startsWith".into(),
            Tok::EndsWith => "endsWith".into(),
            Tok::Contains => "contains".into(),
            Tok::Matches => "matches".into(),
            Tok::In => "in".into(),
            Tok::Not => "not".into(),
            Tok::And => "and".into(),
            Tok::Or => "or".into(),
            Tok::Let => "let".into(),
            other => {
                return Err(format!("expected name after ., got {}", other.describe()));
            }
        };
        Ok(name)
    }

    fn parse_args(&mut self) -> Result<Vec<Expr>, String> {
        if !matches!(self.bump(), Tok::LParen) {
            return Err("expected (".into());
        }
        let mut args = Vec::new();
        if matches!(self.peek(), Tok::RParen) {
            self.bump();
            return Ok(args);
        }
        loop {
            args.push(self.parse_expr(0)?);
            match self.peek() {
                Tok::Comma => {
                    self.bump();
                }
                Tok::RParen => {
                    self.bump();
                    return Ok(args);
                }
                other => {
                    return Err(format!("expected , or ), got {}", other.describe()));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Type checker
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Type {
    Bool,
    Int,
    Float,
    Str,
    List(Box<Type>),
    Range,
    Map,
    Dst,
    Auth,
    Client,
    Env,
    Nil,
    Any,
}

impl Type {
    fn name(&self) -> &'static str {
        match self {
            Type::Bool => "bool",
            Type::Int => "int",
            Type::Float => "float",
            Type::Str => "string",
            Type::List(_) => "array",
            Type::Range => "array",
            Type::Map => "map",
            Type::Dst => "Dst",
            Type::Auth => "Auth",
            Type::Client => "Client",
            Type::Env => "Env",
            Type::Nil => "nil",
            Type::Any => "any",
        }
    }

    fn is_numeric(&self) -> bool {
        matches!(self, Type::Int | Type::Float | Type::Any)
    }

    fn is_bool_like(&self) -> bool {
        matches!(self, Type::Bool | Type::Any)
    }

    fn is_str_like(&self) -> bool {
        matches!(self, Type::Str | Type::Any)
    }

    fn comparable(&self, other: &Type) -> bool {
        if matches!(self, Type::Any | Type::Nil) || matches!(other, Type::Any | Type::Nil) {
            return true;
        }
        if self.is_numeric() && other.is_numeric() {
            return true;
        }
        match (self, other) {
            (Type::Bool, Type::Bool)
            | (Type::Str, Type::Str)
            | (Type::Dst, Type::Dst)
            | (Type::Auth, Type::Auth)
            | (Type::Client, Type::Client)
            | (Type::Env, Type::Env) => true,
            (Type::List(a), Type::List(b)) => a.comparable(b),
            (Type::Range, Type::List(b)) => b.is_numeric(),
            (Type::List(a), Type::Range) => a.is_numeric(),
            (Type::Range, Type::Range) => true,
            _ => false,
        }
    }

    fn unify(a: &Type, b: &Type) -> Type {
        if a == b {
            return a.clone();
        }
        match (a, b) {
            (Type::Any, _) | (_, Type::Any) => Type::Any,
            (Type::Int, Type::Float) | (Type::Float, Type::Int) => Type::Float,
            (Type::Nil, t) | (t, Type::Nil) => t.clone(),
            (Type::List(x), Type::List(y)) => Type::List(Box::new(Type::unify(x, y))),
            _ => Type::Any,
        }
    }
}

struct Checker<'a> {
    factory: &'a mut dyn MatcherFactory,
    scopes: Vec<(String, Type)>,
}

impl Checker<'_> {
    fn lookup(&self, name: &str) -> Option<Type> {
        self.scopes
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, ty)| ty.clone())
    }

    fn check(&mut self, expr: Expr) -> Result<(Expr, Type), String> {
        match expr {
            Expr::Lit(value) => {
                let ty = match &value {
                    Value::Nil => Type::Nil,
                    Value::Bool(_) => Type::Bool,
                    Value::Int(_) => Type::Int,
                    Value::Float(_) => Type::Float,
                    Value::Str(_) => Type::Str,
                    Value::List(items) => {
                        let mut elem = Type::Nil;
                        for item in items {
                            let t = match item {
                                Value::Nil => Type::Nil,
                                Value::Bool(_) => Type::Bool,
                                Value::Int(_) => Type::Int,
                                Value::Float(_) => Type::Float,
                                Value::Str(_) => Type::Str,
                                Value::List(_) | Value::Range(..) => {
                                    Type::List(Box::new(Type::Any))
                                }
                                Value::Map(_) => Type::Map,
                                _ => Type::Any,
                            };
                            elem = Type::unify(&elem, &t);
                        }
                        Type::List(Box::new(elem))
                    }
                    Value::Range(..) => Type::Range,
                    Value::Map(_) => Type::Map,
                    Value::Dst => Type::Dst,
                    Value::Auth => Type::Auth,
                    Value::Client => Type::Client,
                    Value::Env => Type::Env,
                };
                Ok((Expr::Lit(value), ty))
            }
            Expr::List(items) => {
                let mut checked = Vec::with_capacity(items.len());
                let mut elem = Type::Nil;
                for item in items {
                    let (item, ty) = self.check(item)?;
                    elem = Type::unify(&elem, &ty);
                    checked.push(item);
                }
                Ok((Expr::List(checked), Type::List(Box::new(elem))))
            }
            Expr::Map(pairs) => {
                let mut checked = Vec::with_capacity(pairs.len());
                for (key, value) in pairs {
                    let (value, _) = self.check(value)?;
                    checked.push((key, value));
                }
                Ok((Expr::Map(checked), Type::Map))
            }
            Expr::Ident(name) => {
                if let Some(ty) = self.lookup(&name) {
                    return Ok((Expr::Var(name), ty));
                }
                let (root, ty) = match name.as_str() {
                    "proto" => (Root::Proto, Type::Str),
                    "dst" => (Root::Dst, Type::Dst),
                    "auth" => (Root::Auth, Type::Auth),
                    "client" => (Root::Client, Type::Client),
                    "$env" => (Root::Env, Type::Env),
                    _ => return Err(format!("unknown name {name}")),
                };
                Ok((Expr::Root(root), ty))
            }
            Expr::Root(root) => {
                let ty = match root {
                    Root::Proto => Type::Str,
                    Root::Dst => Type::Dst,
                    Root::Auth => Type::Auth,
                    Root::Client => Type::Client,
                    Root::Env => Type::Env,
                };
                Ok((Expr::Root(root), ty))
            }
            Expr::Var(name) => {
                let ty = self
                    .lookup(&name)
                    .ok_or_else(|| format!("unknown name {name}"))?;
                Ok((Expr::Var(name), ty))
            }
            Expr::Member {
                target,
                field,
                optional,
            } => {
                let (target, ty) = self.check(*target)?;
                let field_ty = member_type(&ty, &field, optional)?;
                Ok((
                    Expr::Member {
                        target: Box::new(target),
                        field,
                        optional,
                    },
                    field_ty,
                ))
            }
            Expr::Index {
                target,
                index,
                optional,
            } => {
                let (target, ty) = self.check(*target)?;
                let (index, index_ty) = self.check(*index)?;
                let result = match ty {
                    Type::List(elem) => *elem,
                    Type::Str => Type::Str,
                    Type::Range => Type::Int,
                    Type::Map => Type::Any,
                    Type::Any => Type::Any,
                    other => {
                        return Err(format!(
                            "invalid operation: index (mismatched type {})",
                            other.name()
                        ));
                    }
                };
                if !matches!(index_ty, Type::Int | Type::Str | Type::Any) {
                    return Err(format!(
                        "invalid operation: index (mismatched type {})",
                        index_ty.name()
                    ));
                }
                Ok((
                    Expr::Index {
                        target: Box::new(target),
                        index: Box::new(index),
                        optional,
                    },
                    result,
                ))
            }
            Expr::Slice { target, from, to } => {
                let (target, ty) = self.check(*target)?;
                let from = match from {
                    Some(expr) => {
                        let (expr, t) = self.check(*expr)?;
                        if !t.is_numeric() {
                            return Err(format!(
                                "invalid operation: slice (mismatched type {})",
                                t.name()
                            ));
                        }
                        Some(Box::new(expr))
                    }
                    None => None,
                };
                let to = match to {
                    Some(expr) => {
                        let (expr, t) = self.check(*expr)?;
                        if !t.is_numeric() {
                            return Err(format!(
                                "invalid operation: slice (mismatched type {})",
                                t.name()
                            ));
                        }
                        Some(Box::new(expr))
                    }
                    None => None,
                };
                let result = match ty {
                    Type::List(elem) => Type::List(elem),
                    Type::Str => Type::Str,
                    Type::Any => Type::Any,
                    other => {
                        return Err(format!(
                            "invalid operation: slice (mismatched type {})",
                            other.name()
                        ));
                    }
                };
                Ok((
                    Expr::Slice {
                        target: Box::new(target),
                        from,
                        to,
                    },
                    result,
                ))
            }
            Expr::Call { callee, args } => self.check_call(*callee, args),
            Expr::MethodCall { .. } | Expr::Builtin { .. } | Expr::Matcher { .. } => {
                // Only produced by the checker; re-checking them is not needed.
                Err("internal error: expression already checked".into())
            }
            Expr::Unary { op, expr } => {
                let (expr, ty) = self.check(*expr)?;
                let result = match op {
                    UnOp::Not => {
                        if !ty.is_bool_like() {
                            return Err(format!(
                                "invalid operation: ! (mismatched type {})",
                                ty.name()
                            ));
                        }
                        Type::Bool
                    }
                    UnOp::Neg | UnOp::Pos => {
                        if !ty.is_numeric() {
                            return Err(format!(
                                "invalid operation: - (mismatched type {})",
                                ty.name()
                            ));
                        }
                        ty
                    }
                };
                Ok((
                    Expr::Unary {
                        op,
                        expr: Box::new(expr),
                    },
                    result,
                ))
            }
            Expr::Binary {
                op,
                left,
                right,
                regex: _,
            } => self.check_binary(op, *left, *right),
            Expr::Ternary {
                cond,
                then,
                otherwise,
            } => {
                let (cond, cond_ty) = self.check(*cond)?;
                if !cond_ty.is_bool_like() {
                    return Err(format!(
                        "invalid operation: ? (mismatched type {})",
                        cond_ty.name()
                    ));
                }
                let (then, then_ty) = self.check(*then)?;
                let (otherwise, otherwise_ty) = self.check(*otherwise)?;
                let result = Type::unify(&then_ty, &otherwise_ty);
                Ok((
                    Expr::Ternary {
                        cond: Box::new(cond),
                        then: Box::new(then),
                        otherwise: Box::new(otherwise),
                    },
                    result,
                ))
            }
            Expr::Elvis { cond, otherwise } => {
                let (cond, cond_ty) = self.check(*cond)?;
                let (otherwise, otherwise_ty) = self.check(*otherwise)?;
                let result = Type::unify(&cond_ty, &otherwise_ty);
                Ok((
                    Expr::Elvis {
                        cond: Box::new(cond),
                        otherwise: Box::new(otherwise),
                    },
                    result,
                ))
            }
            Expr::Let { name, value, body } => {
                let (value, value_ty) = self.check(*value)?;
                self.scopes.push((name.clone(), value_ty));
                let result = self.check(*body);
                self.scopes.pop();
                let (body, body_ty) = result?;
                Ok((
                    Expr::Let {
                        name,
                        value: Box::new(value),
                        body: Box::new(body),
                    },
                    body_ty,
                ))
            }
            Expr::Seq(nodes) => {
                let mut checked = Vec::with_capacity(nodes.len());
                let mut last = Type::Nil;
                for node in nodes {
                    let (node, ty) = self.check(node)?;
                    checked.push(node);
                    last = ty;
                }
                Ok((Expr::Seq(checked), last))
            }
        }
    }

    fn check_call(&mut self, callee: Expr, args: Vec<Expr>) -> Result<(Expr, Type), String> {
        match callee {
            Expr::Ident(name) => {
                if let Some(kind) = MatcherKind::from_name(&name) {
                    return self.check_matcher(kind, args);
                }
                if matches!(name.as_str(), "now" | "date" | "duration" | "timezone") {
                    return Err(format!(
                        "unknown name {name} ({name} is disabled in ACL expressions)"
                    ));
                }
                if is_unsupported_closure_builtin(&name) {
                    return Err(format!(
                        "unknown name {name} ({name} with predicate/closure is not supported in ACL expressions)"
                    ));
                }
                let Some(spec) = builtin_spec(&name) else {
                    return Err(format!("unknown name {name}"));
                };
                self.check_builtin_call(&name, spec, None, args, false)
            }
            Expr::Member {
                target,
                field,
                optional,
            } => {
                let (target, target_ty) = self.check(*target)?;
                if optional && matches!(target_ty, Type::Nil) {
                    // Optional call on nil evaluates to nil at runtime.
                    let mut args_checked = Vec::with_capacity(args.len());
                    for arg in args {
                        args_checked.push(self.check(arg)?.0);
                    }
                    return Ok((
                        Expr::Builtin {
                            name: "__nil_method".into(),
                            args: std::iter::once(target).chain(args_checked).collect(),
                            regex: None,
                        },
                        Type::Any,
                    ));
                }
                let Some(spec) = builtin_spec(&field) else {
                    return Err(format!("unknown name {field}"));
                };
                self.check_builtin_call(&field, spec, Some((target, target_ty)), args, true)
            }
            other => {
                // Evaluate the callee for error reporting, then reject.
                let _ = self.check(other)?;
                Err("cannot call non-function".into())
            }
        }
    }

    fn check_matcher(
        &mut self,
        kind: MatcherKind,
        args: Vec<Expr>,
    ) -> Result<(Expr, Type), String> {
        let name = kind.name();
        if args.is_empty() || args.len() > 2 {
            return Err(format!(
                "{name}() takes 1 or 2 arguments, got {}",
                args.len()
            ));
        }
        let mut args = args.into_iter();
        let pattern = match args.next().unwrap() {
            Expr::Lit(Value::Str(s)) => s,
            _ => {
                return Err(format!(
                    "{name}(): the pattern (first argument) must be a string literal"
                ));
            }
        };
        let matcher = self.factory.compile_matcher(kind, &pattern)?;
        let arg = match args.next() {
            None => None,
            Some(arg) => {
                let (arg, ty) = self.check(arg)?;
                match ty {
                    Type::Str | Type::Dst | Type::Env | Type::Any => Some(Box::new(arg)),
                    other => {
                        return Err(format!(
                            "{name}: unsupported argument type {} (expected string, dst or $env)",
                            other.name()
                        ));
                    }
                }
            }
        };
        Ok((Expr::Matcher { matcher, arg }, Type::Bool))
    }

    fn check_builtin_call(
        &mut self,
        name: &str,
        spec: BuiltinSpec,
        receiver: Option<(Expr, Type)>,
        args: Vec<Expr>,
        is_method: bool,
    ) -> Result<(Expr, Type), String> {
        let mut checked = Vec::with_capacity(args.len() + 1);
        let mut types = Vec::with_capacity(args.len() + 1);
        if let Some((target, ty)) = receiver {
            checked.push(target);
            types.push(ty);
        }
        for arg in args {
            let (arg, ty) = self.check(arg)?;
            checked.push(arg);
            types.push(ty);
        }
        let argc = checked.len();
        if argc < spec.min || argc > spec.max {
            let expected = if spec.min == spec.max {
                format!("{}", spec.min)
            } else {
                format!("{}..{}", spec.min, spec.max)
            };
            return Err(format!(
                "invalid number of arguments for {name} (expected {expected}, got {argc})"
            ));
        }
        let _ = &types;
        let ret = builtin_ret_type(name, &types)?;
        let mut regex = None;
        if name == "matches" {
            // The regex is always the second argument, with or without a
            // method receiver.
            if let Some(Expr::Lit(Value::Str(pattern))) = checked.get(1) {
                let compiled =
                    Regex::new(pattern).map_err(|e| format!("invalid regex {:?}: {e}", pattern))?;
                regex = Some(Arc::new(compiled));
            }
        }
        let expr = if is_method {
            let target = checked.remove(0);
            Expr::MethodCall {
                target: Box::new(target),
                name: name.to_owned(),
                args: checked,
                regex,
            }
        } else {
            Expr::Builtin {
                name: name.to_owned(),
                args: checked,
                regex,
            }
        };
        Ok((expr, ret))
    }

    fn check_binary(&mut self, op: BinOp, left: Expr, right: Expr) -> Result<(Expr, Type), String> {
        let (left, lt) = self.check(left)?;
        let (right, rt) = self.check(right)?;
        let mut regex = None;
        let ty = match op {
            BinOp::Or | BinOp::And => {
                if !lt.is_bool_like() || !rt.is_bool_like() {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Bool
            }
            BinOp::Eq | BinOp::Ne => {
                if !lt.comparable(&rt) {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Bool
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let numeric = lt.is_numeric() && rt.is_numeric();
                let strings = lt.is_str_like() && rt.is_str_like();
                if !numeric && !strings {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Bool
            }
            BinOp::Add => {
                if lt.is_numeric() && rt.is_numeric() {
                    Type::unify(&lt, &rt)
                } else if lt.is_str_like() && rt.is_str_like() {
                    Type::Str
                } else {
                    return Err(format!(
                        "invalid operation: + (mismatched types {} and {})",
                        lt.name(),
                        rt.name()
                    ));
                }
            }
            BinOp::Sub | BinOp::Mul => {
                if !lt.is_numeric() || !rt.is_numeric() {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::unify(&lt, &rt)
            }
            BinOp::Div | BinOp::Pow => {
                if !lt.is_numeric() || !rt.is_numeric() {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Float
            }
            BinOp::Mod => {
                if !matches!(lt, Type::Int | Type::Any) || !matches!(rt, Type::Int | Type::Any) {
                    return Err(format!(
                        "invalid operation: % (mismatched types {} and {})",
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Int
            }
            BinOp::Range => {
                if !matches!(lt, Type::Int | Type::Any) || !matches!(rt, Type::Int | Type::Any) {
                    return Err(format!(
                        "invalid operation: .. (mismatched types {} and {})",
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Range
            }
            BinOp::In => {
                match &rt {
                    Type::List(elem) => {
                        if !lt.comparable(elem) {
                            return Err(format!(
                                "cannot use {} as type {} in array",
                                lt.name(),
                                elem.name()
                            ));
                        }
                    }
                    Type::Range => {
                        if !matches!(lt, Type::Int | Type::Any) {
                            return Err(format!("cannot use {} as type int in array", lt.name()));
                        }
                    }
                    Type::Map => {
                        if !matches!(lt, Type::Str | Type::Any) {
                            return Err(format!(
                                "cannot use {} as type string in map key",
                                lt.name()
                            ));
                        }
                    }
                    Type::Dst | Type::Auth | Type::Client | Type::Env => {
                        if !lt.is_str_like() {
                            return Err(format!(
                                "cannot use {} as type string in field name",
                                lt.name()
                            ));
                        }
                    }
                    Type::Any => {}
                    other => {
                        return Err(format!(
                            "invalid operation: in (mismatched types {} and {})",
                            lt.name(),
                            other.name()
                        ));
                    }
                }
                Type::Bool
            }
            BinOp::Matches => {
                if let Expr::Lit(Value::Str(pattern)) = &right {
                    let compiled = Regex::new(pattern)
                        .map_err(|e| format!("invalid regex {:?}: {e}", pattern))?;
                    regex = Some(Arc::new(compiled));
                }
                if !lt.is_str_like() || !rt.is_str_like() {
                    return Err(format!(
                        "invalid operation: matches (mismatched types {} and {})",
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Bool
            }
            BinOp::Contains | BinOp::StartsWith | BinOp::EndsWith => {
                if !lt.is_str_like() || !rt.is_str_like() {
                    return Err(format!(
                        "invalid operation: {} (mismatched types {} and {})",
                        bin_op_name(op),
                        lt.name(),
                        rt.name()
                    ));
                }
                Type::Bool
            }
            BinOp::Coalesce => {
                if matches!(lt, Type::Nil) {
                    rt
                } else if matches!(rt, Type::Nil) {
                    lt
                } else {
                    Type::unify(&lt, &rt)
                }
            }
        };
        Ok((
            Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                regex,
            },
            ty,
        ))
    }
}

fn bin_op_name(op: BinOp) -> &'static str {
    match op {
        BinOp::Or => "||",
        BinOp::And => "&&",
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
        BinOp::In => "in",
        BinOp::Matches => "matches",
        BinOp::Contains => "contains",
        BinOp::StartsWith => "startsWith",
        BinOp::EndsWith => "endsWith",
        BinOp::Range => "..",
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Mod => "%",
        BinOp::Pow => "**",
        BinOp::Coalesce => "??",
    }
}

fn member_type(ty: &Type, field: &str, optional: bool) -> Result<Type, String> {
    let result = match ty {
        Type::Dst => match field {
            "host" => Some(Type::Str),
            "port" => Some(Type::Int),
            "ipv4" | "ipv6" => Some(Type::Str),
            _ => None,
        },
        Type::Auth => match field {
            "id" => Some(Type::Str),
            _ => None,
        },
        Type::Client => match field {
            "ip" => Some(Type::Str),
            "port" => Some(Type::Int),
            _ => None,
        },
        Type::Env => match field {
            "proto" => Some(Type::Str),
            "dst" => Some(Type::Dst),
            "auth" => Some(Type::Auth),
            "client" => Some(Type::Client),
            _ => None,
        },
        Type::Map => Some(Type::Any),
        Type::Any => Some(Type::Any),
        Type::Nil => {
            if optional {
                return Ok(Type::Nil);
            }
            return Err(format!("type nil has no field {field}"));
        }
        _ => None,
    };
    match result {
        Some(t) => Ok(t),
        None if optional => Ok(Type::Any),
        None => Err(format!("type {} has no field {field}", ty.name())),
    }
}

struct BuiltinSpec {
    min: usize,
    max: usize,
}

fn builtin_spec(name: &str) -> Option<BuiltinSpec> {
    let (min, max) = match name {
        "len" | "type" | "abs" | "ceil" | "floor" | "round" | "int" | "float" | "string"
        | "upper" | "lower" | "sum" | "mean" | "median" | "first" | "last" | "keys" | "values"
        | "reverse" | "uniq" | "flatten" | "sort" | "toJSON" | "fromJSON" | "toBase64"
        | "fromBase64" => (1, 1),
        "trim" | "trimPrefix" | "trimSuffix" => (1, 2),
        "split" | "splitAfter" => (2, 3),
        "replace" => (3, 4),
        "repeat" | "join" | "indexOf" | "lastIndexOf" | "hasPrefix" | "hasSuffix"
        | "startsWith" | "endsWith" | "contains" | "matches" | "take" => (2, 2),
        "get" => (2, 3),
        "min" | "max" | "concat" => (1, 64),
        _ => return None,
    };
    Some(BuiltinSpec { min, max })
}

fn builtin_ret_type(name: &str, args: &[Type]) -> Result<Type, String> {
    match name {
        "len" => match &args[0] {
            Type::Str | Type::List(_) | Type::Map | Type::Range | Type::Any => Ok(Type::Int),
            other => Err(format!("invalid argument for len (type {})", other.name())),
        },
        "type" | "string" | "toJSON" | "toBase64" | "fromBase64" => Ok(Type::Str),
        "abs" => match &args[0] {
            Type::Int => Ok(Type::Int),
            Type::Float => Ok(Type::Float),
            Type::Any => Ok(Type::Any),
            other => Err(format!("invalid argument for abs (type {})", other.name())),
        },
        "ceil" | "floor" | "round" => match &args[0] {
            Type::Int | Type::Float | Type::Any => Ok(Type::Float),
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
        },
        "int" => match &args[0] {
            Type::Int | Type::Float | Type::Str | Type::Any => Ok(Type::Int),
            other => Err(format!("invalid argument for int (type {})", other.name())),
        },
        "float" => match &args[0] {
            Type::Int | Type::Float | Type::Str | Type::Any => Ok(Type::Float),
            other => Err(format!(
                "invalid argument for float (type {})",
                other.name()
            )),
        },
        "trim" | "trimPrefix" | "trimSuffix" => match args {
            [Type::Str | Type::Any, ..] => Ok(Type::Str),
            [other] => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
            _ => Ok(Type::Str),
        },
        "upper" | "lower" => match &args[0] {
            Type::Str | Type::Any => Ok(Type::Str),
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
        },
        "split" | "splitAfter" => {
            if !args[0].is_str_like() || !args.get(1).is_none_or(Type::is_str_like) {
                return Err(format!("invalid argument for {name}"));
            }
            Ok(Type::List(Box::new(Type::Str)))
        }
        "replace" => {
            if !args.iter().take(3).all(Type::is_str_like) {
                return Err("invalid argument for replace".into());
            }
            Ok(Type::Str)
        }
        "repeat" => {
            if !args[0].is_str_like() || !matches!(args[1], Type::Int | Type::Any) {
                return Err("invalid argument for repeat".into());
            }
            Ok(Type::Str)
        }
        "join" => {
            if !matches!(args[0], Type::List(_) | Type::Any) || !args[1].is_str_like() {
                return Err("invalid argument for join".into());
            }
            Ok(Type::Str)
        }
        "indexOf" | "lastIndexOf" => {
            if !args[0].is_str_like() || !args[1].is_str_like() {
                return Err(format!("invalid argument for {name}"));
            }
            Ok(Type::Int)
        }
        "hasPrefix" | "hasSuffix" | "startsWith" | "endsWith" | "contains" | "matches" => {
            if !args[0].is_str_like() || !args[1].is_str_like() {
                return Err(format!("invalid argument for {name}"));
            }
            Ok(Type::Bool)
        }
        "min" | "max" => {
            if args.len() == 1
                && let Type::List(elem) = &args[0]
            {
                if !elem.is_numeric() {
                    return Err(format!("invalid argument for {name}"));
                }
                return Ok((**elem).clone());
            }
            let mut ty = Type::Int;
            for arg in args {
                if !arg.is_numeric() {
                    return Err(format!("invalid argument for {name}"));
                }
                ty = Type::unify(&ty, arg);
            }
            Ok(ty)
        }
        "sum" => match &args[0] {
            Type::List(elem) => Ok((**elem).clone()),
            Type::Any => Ok(Type::Any),
            other => Err(format!("invalid argument for sum (type {})", other.name())),
        },
        "mean" | "median" => match &args[0] {
            Type::List(_) | Type::Any => Ok(Type::Float),
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
        },
        "first" | "last" => match &args[0] {
            Type::List(elem) => Ok((**elem).clone()),
            Type::Str => Ok(Type::Str),
            Type::Any => Ok(Type::Any),
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
        },
        "get" => match &args[0] {
            Type::Map => Ok(Type::Any),
            Type::List(elem) => Ok((**elem).clone()),
            Type::Str => Ok(Type::Str),
            Type::Any => Ok(Type::Any),
            other => Err(format!("invalid argument for get (type {})", other.name())),
        },
        "take" => match &args[0] {
            Type::List(elem) => Ok(Type::List(elem.clone())),
            Type::Str => Ok(Type::Str),
            Type::Any => Ok(Type::Any),
            other => Err(format!("invalid argument for take (type {})", other.name())),
        },
        "keys" => Ok(Type::List(Box::new(Type::Str))),
        "values" => Ok(Type::List(Box::new(Type::Any))),
        "reverse" => match &args[0] {
            Type::List(elem) => Ok(Type::List(elem.clone())),
            Type::Str => Ok(Type::Str),
            Type::Any => Ok(Type::Any),
            other => Err(format!(
                "invalid argument for reverse (type {})",
                other.name()
            )),
        },
        "uniq" | "sort" => match &args[0] {
            Type::List(elem) => Ok(Type::List(elem.clone())),
            Type::Any => Ok(Type::List(Box::new(Type::Any))),
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.name()
            )),
        },
        "flatten" => match &args[0] {
            Type::List(elem) => match &**elem {
                Type::List(inner) => Ok(Type::List(inner.clone())),
                Type::Any => Ok(Type::List(Box::new(Type::Any))),
                other => Err(format!(
                    "invalid argument for flatten (type {})",
                    other.name()
                )),
            },
            Type::Any => Ok(Type::List(Box::new(Type::Any))),
            other => Err(format!(
                "invalid argument for flatten (type {})",
                other.name()
            )),
        },
        "concat" => {
            let mut elem = Type::Nil;
            for arg in args {
                match arg {
                    Type::List(t) => elem = Type::unify(&elem, t),
                    Type::Any => elem = Type::Any,
                    other => {
                        return Err(format!(
                            "invalid argument for concat (type {})",
                            other.name()
                        ));
                    }
                }
            }
            Ok(Type::List(Box::new(elem)))
        }
        "fromJSON" => Ok(Type::Any),
        other => Err(format!("unknown function {other}")),
    }
}

fn is_unsupported_closure_builtin(name: &str) -> bool {
    matches!(
        name,
        "all"
            | "none"
            | "any"
            | "one"
            | "filter"
            | "map"
            | "find"
            | "findIndex"
            | "findLast"
            | "findLastIndex"
            | "count"
            | "groupBy"
            | "sortBy"
            | "reduce"
    )
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

struct EvalCtx<'a> {
    env: &'a RequestEnv,
    scopes: Vec<(String, Value)>,
}

impl EvalCtx<'_> {
    fn lookup(&self, name: &str) -> Option<Value> {
        self.scopes
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
}

fn eval(expr: &Expr, ctx: &mut EvalCtx<'_>) -> Result<Value, String> {
    match expr {
        Expr::Lit(value) => Ok(value.clone()),
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval(item, ctx)?);
            }
            Ok(Value::List(out))
        }
        Expr::Map(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            for (key, value) in pairs {
                out.push((key.clone(), eval(value, ctx)?));
            }
            Ok(Value::Map(out))
        }
        Expr::Root(root) => Ok(match root {
            Root::Proto => Value::Str(ctx.env.proto.clone()),
            Root::Dst => Value::Dst,
            Root::Auth => Value::Auth,
            Root::Client => Value::Client,
            Root::Env => Value::Env,
        }),
        Expr::Var(name) => ctx
            .lookup(name)
            .ok_or_else(|| format!("unknown name {name}")),
        Expr::Ident(name) => Err(format!("internal error: unresolved name {name}")),
        Expr::Member {
            target,
            field,
            optional,
        } => {
            let target = eval(target, ctx)?;
            if matches!(target, Value::Nil) {
                if *optional {
                    return Ok(Value::Nil);
                }
                return Err(format!("cannot fetch {field} from nil"));
            }
            match target {
                Value::Dst => match field.as_str() {
                    "host" => Ok(Value::Str(ctx.env.host.clone())),
                    "port" => Ok(Value::Int(i64::from(ctx.env.port))),
                    "ipv4" => Ok(Value::Str(ctx.env.ipv4_string())),
                    "ipv6" => Ok(Value::Str(ctx.env.ipv6_string())),
                    _ => Err(format!("type Dst has no field {field}")),
                },
                Value::Auth => match field.as_str() {
                    "id" => Ok(Value::Str(ctx.env.auth_id.clone())),
                    _ => Err(format!("type Auth has no field {field}")),
                },
                Value::Client => match field.as_str() {
                    "ip" => Ok(Value::Str(ctx.env.client_ip_string())),
                    "port" => Ok(Value::Int(i64::from(ctx.env.client_port))),
                    _ => Err(format!("type Client has no field {field}")),
                },
                Value::Env => match field.as_str() {
                    "proto" => Ok(Value::Str(ctx.env.proto.clone())),
                    "dst" => Ok(Value::Dst),
                    "auth" => Ok(Value::Auth),
                    "client" => Ok(Value::Client),
                    _ => Err(format!("type Env has no field {field}")),
                },
                Value::Map(pairs) => Ok(pairs
                    .iter()
                    .find(|(k, _)| k == field)
                    .map(|(_, v)| v.clone())
                    .unwrap_or(Value::Nil)),
                other => Err(format!("type {} has no field {field}", other.type_name())),
            }
        }
        Expr::Index {
            target,
            index,
            optional,
        } => {
            let target = eval(target, ctx)?;
            let index = eval(index, ctx)?;
            if matches!(target, Value::Nil) {
                if *optional {
                    return Ok(Value::Nil);
                }
                return Err("cannot index nil".into());
            }
            match target {
                Value::List(items) => {
                    let i = to_int(&index)?;
                    let len = items.len() as i64;
                    let i = if i < 0 { len + i } else { i };
                    if i < 0 || i >= len {
                        return Err("index out of range".into());
                    }
                    Ok(items[i as usize].clone())
                }
                Value::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let i = to_int(&index)?;
                    let len = chars.len() as i64;
                    let i = if i < 0 { len + i } else { i };
                    if i < 0 || i >= len {
                        return Err("index out of range".into());
                    }
                    Ok(Value::Str(chars[i as usize].to_string()))
                }
                Value::Range(start, end) => {
                    let i = to_int(&index)?;
                    let v = start.saturating_add(i);
                    if i < 0 || v > end {
                        return Err("index out of range".into());
                    }
                    Ok(Value::Int(v))
                }
                Value::Map(pairs) => {
                    let key = to_str(&index)?;
                    Ok(pairs
                        .iter()
                        .find(|(k, _)| k == &key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or(Value::Nil))
                }
                other => Err(format!("cannot index {}", other.type_name())),
            }
        }
        Expr::Slice { target, from, to } => {
            let target = eval(target, ctx)?;
            let from = match from {
                Some(e) => Some(to_int(&eval(e, ctx)?)?),
                None => None,
            };
            let to = match to {
                Some(e) => Some(to_int(&eval(e, ctx)?)?),
                None => None,
            };
            let slice_bounds = |len: usize| -> Result<(usize, usize), String> {
                let len = len as i64;
                let norm = |v: i64| if v < 0 { (len + v).max(0) } else { v.min(len) };
                let start = from.map(norm).unwrap_or(0);
                let end = to.map(norm).unwrap_or(len);
                if end < start {
                    return Err("invalid slice bounds".into());
                }
                Ok((start as usize, end as usize))
            };
            match target {
                Value::List(items) => {
                    let (start, end) = slice_bounds(items.len())?;
                    Ok(Value::List(items[start..end].to_vec()))
                }
                Value::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let (start, end) = slice_bounds(chars.len())?;
                    Ok(Value::Str(chars[start..end].iter().collect()))
                }
                Value::Range(start, end) => {
                    let items: Vec<Value> = if end >= start {
                        (start..=end).map(Value::Int).collect()
                    } else {
                        Vec::new()
                    };
                    let (s, e) = slice_bounds(items.len())?;
                    Ok(Value::List(items[s..e].to_vec()))
                }
                other => Err(format!("cannot slice {}", other.type_name())),
            }
        }
        Expr::Matcher { matcher, arg, .. } => {
            let host = match arg {
                None => ctx.env.host_info(),
                Some(arg) => match eval(arg, ctx)? {
                    Value::Dst | Value::Env => ctx.env.host_info(),
                    Value::Str(s) => HostInfo::from_string(&s),
                    other => {
                        return Err(format!(
                            "unsupported matcher argument type {}",
                            other.type_name()
                        ));
                    }
                },
            };
            Ok(Value::Bool(matcher.matches(&host)))
        }
        Expr::Builtin { name, args, regex } => {
            if name == "__nil_method" {
                return Ok(Value::Nil);
            }
            let mut values = Vec::with_capacity(args.len());
            for arg in args {
                values.push(eval(arg, ctx)?);
            }
            eval_builtin(name, values, regex.as_deref())
        }
        Expr::MethodCall {
            target,
            name,
            args,
            regex,
        } => {
            let mut values = Vec::with_capacity(args.len() + 1);
            values.push(eval(target, ctx)?);
            for arg in args {
                values.push(eval(arg, ctx)?);
            }
            if matches!(values[0], Value::Nil) {
                // Method call on nil: matches upstream nil handling for the
                // string operators, and is a runtime error for the rest.
                if matches!(
                    name.as_str(),
                    "contains" | "startsWith" | "endsWith" | "matches" | "hasPrefix" | "hasSuffix"
                ) {
                    return Ok(Value::Bool(false));
                }
                return Err("cannot call method on nil".into());
            }
            eval_builtin(name, values, regex.as_deref())
        }
        Expr::Call { .. } => Err("internal error: unresolved call".into()),
        Expr::Unary { op, expr } => {
            let value = eval(expr, ctx)?;
            match op {
                UnOp::Not => Ok(Value::Bool(!to_bool(&value)?)),
                UnOp::Neg => match value {
                    Value::Int(v) => Ok(Value::Int(v.wrapping_neg())),
                    Value::Float(v) => Ok(Value::Float(-v)),
                    other => Err(format!("invalid operation: - {}", other.type_name())),
                },
                UnOp::Pos => match value {
                    Value::Int(v) => Ok(Value::Int(v)),
                    Value::Float(v) => Ok(Value::Float(v)),
                    other => Err(format!("invalid operation: + {}", other.type_name())),
                },
            }
        }
        Expr::Binary {
            op,
            left,
            right,
            regex,
        } => eval_binary(*op, left, right, regex.as_deref(), ctx),
        Expr::Ternary {
            cond,
            then,
            otherwise,
        } => {
            if to_bool(&eval(cond, ctx)?)? {
                eval(then, ctx)
            } else {
                eval(otherwise, ctx)
            }
        }
        Expr::Elvis { cond, otherwise } => {
            let value = eval(cond, ctx)?;
            if matches!(value, Value::Nil) {
                eval(otherwise, ctx)
            } else {
                Ok(value)
            }
        }
        Expr::Let { name, value, body } => {
            let value = eval(value, ctx)?;
            ctx.scopes.push((name.clone(), value));
            let result = eval(body, ctx);
            ctx.scopes.pop();
            result
        }
        Expr::Seq(nodes) => {
            let mut last = Value::Nil;
            for node in nodes {
                last = eval(node, ctx)?;
            }
            Ok(last)
        }
    }
}

fn eval_binary(
    op: BinOp,
    left: &Expr,
    right: &Expr,
    regex: Option<&Regex>,
    ctx: &mut EvalCtx<'_>,
) -> Result<Value, String> {
    match op {
        BinOp::And => {
            let l = to_bool(&eval(left, ctx)?)?;
            if !l {
                return Ok(Value::Bool(false));
            }
            Ok(Value::Bool(to_bool(&eval(right, ctx)?)?))
        }
        BinOp::Or => {
            let l = to_bool(&eval(left, ctx)?)?;
            if l {
                return Ok(Value::Bool(true));
            }
            Ok(Value::Bool(to_bool(&eval(right, ctx)?)?))
        }
        BinOp::Coalesce => {
            let l = eval(left, ctx)?;
            if !matches!(l, Value::Nil) {
                return Ok(l);
            }
            eval(right, ctx)
        }
        _ => {
            let l = eval(left, ctx)?;
            let r = eval(right, ctx)?;
            match op {
                BinOp::Eq => Ok(Value::Bool(value_eq(&l, &r))),
                BinOp::Ne => Ok(Value::Bool(!value_eq(&l, &r))),
                BinOp::Lt => Ok(Value::Bool(value_cmp(&l, &r)? < 0)),
                BinOp::Le => Ok(Value::Bool(value_cmp(&l, &r)? <= 0)),
                BinOp::Gt => Ok(Value::Bool(value_cmp(&l, &r)? > 0)),
                BinOp::Ge => Ok(Value::Bool(value_cmp(&l, &r)? >= 0)),
                BinOp::In => eval_in(&l, &r).map(Value::Bool),
                BinOp::Matches => {
                    let s = to_str(&l)?;
                    let pattern = to_str(&r)?;
                    match regex {
                        Some(re) => Ok(Value::Bool(re.is_match(&s))),
                        None => {
                            let re = Regex::new(&pattern)
                                .map_err(|e| format!("invalid regex {pattern:?}: {e}"))?;
                            Ok(Value::Bool(re.is_match(&s)))
                        }
                    }
                }
                BinOp::Contains => eval_string_op(&l, &r, |a, b| a.contains(b)),
                BinOp::StartsWith => eval_string_op(&l, &r, |a, b| a.starts_with(b)),
                BinOp::EndsWith => eval_string_op(&l, &r, |a, b| a.ends_with(b)),
                BinOp::Add => match (&l, &r) {
                    (Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
                    _ => match (to_num(&l)?, to_num(&r)?) {
                        (Num::Int(a), Num::Int(b)) => Ok(Value::Int(a.wrapping_add(b))),
                        (a, b) => Ok(Value::Float(a.as_f64() + b.as_f64())),
                    },
                },
                BinOp::Sub => match (to_num(&l)?, to_num(&r)?) {
                    (Num::Int(a), Num::Int(b)) => Ok(Value::Int(a.wrapping_sub(b))),
                    (a, b) => Ok(Value::Float(a.as_f64() - b.as_f64())),
                },
                BinOp::Mul => match (to_num(&l)?, to_num(&r)?) {
                    (Num::Int(a), Num::Int(b)) => Ok(Value::Int(a.wrapping_mul(b))),
                    (a, b) => Ok(Value::Float(a.as_f64() * b.as_f64())),
                },
                BinOp::Div => {
                    let (a, b) = (to_f64(&l)?, to_f64(&r)?);
                    Ok(Value::Float(a / b))
                }
                BinOp::Mod => {
                    let (a, b) = (to_int(&l)?, to_int(&r)?);
                    if b == 0 {
                        return Err("integer divide by zero".into());
                    }
                    Ok(Value::Int(a.wrapping_rem(b)))
                }
                BinOp::Pow => {
                    let (a, b) = (to_f64(&l)?, to_f64(&r)?);
                    Ok(Value::Float(a.powf(b)))
                }
                BinOp::Range => {
                    let (a, b) = (to_int(&l)?, to_int(&r)?);
                    Ok(Value::Range(a, b))
                }
                BinOp::And | BinOp::Or | BinOp::Coalesce => unreachable!(),
            }
        }
    }
}

fn eval_string_op(l: &Value, r: &Value, f: impl Fn(&str, &str) -> bool) -> Result<Value, String> {
    if matches!(l, Value::Nil) || matches!(r, Value::Nil) {
        return Ok(Value::Bool(false));
    }
    Ok(Value::Bool(f(&to_str(l)?, &to_str(r)?)))
}

fn eval_in(needle: &Value, haystack: &Value) -> Result<bool, String> {
    match haystack {
        Value::List(items) => Ok(items.iter().any(|item| value_eq(item, needle))),
        Value::Range(start, end) => {
            let v = to_int(needle)?;
            Ok(v >= *start && v <= *end)
        }
        Value::Map(pairs) => {
            let key = to_str(needle)?;
            Ok(pairs.iter().any(|(k, _)| k == &key))
        }
        Value::Dst => Ok(matches!(
            to_str(needle)?.as_str(),
            "host" | "port" | "ipv4" | "ipv6"
        )),
        Value::Auth => Ok(to_str(needle)? == "id"),
        Value::Client => Ok(matches!(to_str(needle)?.as_str(), "ip" | "port")),
        Value::Env => Ok(matches!(
            to_str(needle)?.as_str(),
            "proto" | "dst" | "auth" | "client"
        )),
        other => Err(format!(
            "operator \"in\" not defined on {}",
            other.type_name()
        )),
    }
}

fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Nil, Value::Nil) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::Int(x), Value::Float(y)) => (*x as f64) == *y,
        (Value::Float(x), Value::Int(y)) => *x == (*y as f64),
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::List(x), Value::List(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(a, b)| value_eq(a, b))
        }
        (Value::Map(x), Value::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && value_eq(v, v2)))
        }
        (Value::Range(x1, x2), Value::Range(y1, y2)) => x1 == y1 && x2 == y2,
        _ => false,
    }
}

fn value_cmp(a: &Value, b: &Value) -> Result<i32, String> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        }),
        (Value::Float(x), Value::Float(y)) => Ok(if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        }),
        (Value::Int(x), Value::Float(y)) => {
            let x = *x as f64;
            Ok(if x < *y {
                -1
            } else if x > *y {
                1
            } else {
                0
            })
        }
        (Value::Float(x), Value::Int(y)) => {
            let y = *y as f64;
            Ok(if *x < y {
                -1
            } else if *x > y {
                1
            } else {
                0
            })
        }
        (Value::Str(x), Value::Str(y)) => Ok(match x.cmp(y) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }),
        _ => Err(format!(
            "invalid operation: cannot compare {} and {}",
            a.type_name(),
            b.type_name()
        )),
    }
}

enum Num {
    Int(i64),
    Float(f64),
}

impl Num {
    fn as_f64(&self) -> f64 {
        match self {
            Num::Int(v) => *v as f64,
            Num::Float(v) => *v,
        }
    }
}

fn to_num(v: &Value) -> Result<Num, String> {
    match v {
        Value::Int(i) => Ok(Num::Int(*i)),
        Value::Float(f) => Ok(Num::Float(*f)),
        other => Err(format!("expected number, got {}", other.type_name())),
    }
}

fn to_f64(v: &Value) -> Result<f64, String> {
    match v {
        Value::Int(i) => Ok(*i as f64),
        Value::Float(f) => Ok(*f),
        other => Err(format!("expected number, got {}", other.type_name())),
    }
}

fn to_int(v: &Value) -> Result<i64, String> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Float(f) => Ok(*f as i64),
        other => Err(format!("expected int, got {}", other.type_name())),
    }
}

fn to_bool(v: &Value) -> Result<bool, String> {
    match v {
        Value::Bool(b) => Ok(*b),
        other => Err(format!("expected bool, got {}", other.type_name())),
    }
}

fn to_str(v: &Value) -> Result<String, String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        other => Err(format!("expected string, got {}", other.type_name())),
    }
}

fn to_list(v: &Value) -> Result<Vec<Value>, String> {
    match v {
        Value::List(items) => Ok(items.clone()),
        Value::Range(start, end) => {
            if end < start {
                return Ok(Vec::new());
            }
            let len = (*end - *start + 1).max(0);
            if len > 1_000_000 {
                return Err("range too large".into());
            }
            Ok((*start..=*end).map(Value::Int).collect())
        }
        other => Err(format!("expected array, got {}", other.type_name())),
    }
}

fn value_to_json(v: &Value) -> Result<serde_json::Value, String> {
    Ok(match v {
        Value::Nil => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(i) => serde_json::Value::Number((*i).into()),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or("cannot represent float in JSON")?,
        Value::Str(s) => serde_json::Value::String(s.clone()),
        Value::List(items) => serde_json::Value::Array(
            items
                .iter()
                .map(value_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Value::Range(start, end) => {
            let mut items = Vec::new();
            if end >= start {
                for i in *start..=*end {
                    items.push(serde_json::Value::Number(i.into()));
                }
            }
            serde_json::Value::Array(items)
        }
        Value::Map(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                map.insert(k.clone(), value_to_json(v)?);
            }
            serde_json::Value::Object(map)
        }
        other => return Err(format!("cannot convert {} to JSON", other.type_name())),
    })
}

fn json_to_value(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Nil,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Float(n.as_f64().unwrap_or(f64::NAN)),
        },
        serde_json::Value::String(s) => Value::Str(s.clone()),
        serde_json::Value::Array(items) => Value::List(items.iter().map(json_to_value).collect()),
        serde_json::Value::Object(map) => Value::Map(
            map.iter()
                .map(|(k, v)| (k.clone(), json_to_value(v)))
                .collect(),
        ),
    }
}

fn eval_builtin(name: &str, args: Vec<Value>, regex: Option<&Regex>) -> Result<Value, String> {
    let arg = |i: usize| -> Result<&Value, String> {
        args.get(i)
            .ok_or_else(|| format!("missing argument {i} for {name}"))
    };
    match name {
        "len" => {
            let v = arg(0)?;
            let n = match v {
                Value::Str(s) => s.chars().count(),
                Value::List(items) => items.len(),
                Value::Map(pairs) => pairs.len(),
                Value::Range(start, end) => {
                    if end >= start {
                        (*end - *start + 1).max(0) as usize
                    } else {
                        0
                    }
                }
                other => {
                    return Err(format!(
                        "invalid argument for len (type {})",
                        other.type_name()
                    ));
                }
            };
            Ok(Value::Int(n as i64))
        }
        "type" => Ok(Value::Str(arg(0)?.type_name().to_owned())),
        "abs" => match arg(0)? {
            Value::Int(i) => Ok(Value::Int(i.wrapping_abs())),
            Value::Float(f) => Ok(Value::Float(f.abs())),
            other => Err(format!(
                "invalid argument for abs (type {})",
                other.type_name()
            )),
        },
        "ceil" => Ok(Value::Float(to_f64(arg(0)?)?.ceil())),
        "floor" => Ok(Value::Float(to_f64(arg(0)?)?.floor())),
        "round" => Ok(Value::Float(to_f64(arg(0)?)?.round())),
        "int" => match arg(0)? {
            Value::Int(i) => Ok(Value::Int(*i)),
            Value::Float(f) => Ok(Value::Int(*f as i64)),
            Value::Str(s) => s
                .parse::<i64>()
                .map(Value::Int)
                .map_err(|_| format!("invalid operation: int({s})")),
            other => Err(format!("invalid operation: int({})", other.type_name())),
        },
        "float" => match arg(0)? {
            Value::Int(i) => Ok(Value::Float(*i as f64)),
            Value::Float(f) => Ok(Value::Float(*f)),
            Value::Str(s) => s
                .parse::<f64>()
                .map(Value::Float)
                .map_err(|_| format!("invalid operation: float({s})")),
            other => Err(format!("invalid operation: float({})", other.type_name())),
        },
        "string" => Ok(Value::Str(format_value(arg(0)?))),
        "trim" => {
            let s = to_str(arg(0)?)?;
            let out = if args.len() == 2 {
                let cutset = to_str(arg(1)?)?;
                s.trim_matches(|c| cutset.contains(c)).to_owned()
            } else {
                s.trim().to_owned()
            };
            Ok(Value::Str(out))
        }
        "trimPrefix" => {
            let s = to_str(arg(0)?)?;
            let prefix = if args.len() == 2 {
                to_str(arg(1)?)?
            } else {
                " ".to_owned()
            };
            Ok(Value::Str(s.strip_prefix(&prefix).unwrap_or(&s).to_owned()))
        }
        "trimSuffix" => {
            let s = to_str(arg(0)?)?;
            let suffix = if args.len() == 2 {
                to_str(arg(1)?)?
            } else {
                " ".to_owned()
            };
            Ok(Value::Str(s.strip_suffix(&suffix).unwrap_or(&s).to_owned()))
        }
        "upper" => Ok(Value::Str(to_str(arg(0)?)?.to_uppercase())),
        "lower" => Ok(Value::Str(to_str(arg(0)?)?.to_lowercase())),
        "split" | "splitAfter" => {
            let s = to_str(arg(0)?)?;
            let sep = to_str(arg(1)?)?;
            let n = match args.get(2) {
                Some(v) => Some(to_int(v)?),
                None => None,
            };
            let after = name == "splitAfter";
            Ok(Value::List(
                split_n(&s, &sep, n, after)
                    .into_iter()
                    .map(Value::Str)
                    .collect(),
            ))
        }
        "replace" => {
            let s = to_str(arg(0)?)?;
            let old = to_str(arg(1)?)?;
            let new = to_str(arg(2)?)?;
            let n = match args.get(3) {
                Some(v) => to_int(v)?,
                None => -1,
            };
            if old.is_empty() {
                // Go strings.Replace inserts between UTF-8 runes.
                let mut out = String::new();
                let mut count = 0i64;
                let chars: Vec<char> = s.chars().collect();
                for (i, c) in chars.iter().enumerate() {
                    if n < 0 || count < n {
                        out.push_str(&new);
                        count += 1;
                    }
                    out.push(*c);
                    if i + 1 == chars.len() && (n < 0 || count < n) {
                        out.push_str(&new);
                        count += 1;
                    }
                }
                return Ok(Value::Str(out));
            }
            Ok(Value::Str(replace_n(&s, &old, &new, n)))
        }
        "repeat" => {
            let s = to_str(arg(0)?)?;
            let n = to_int(arg(1)?)?;
            if n < 0 {
                return Err("negative repeat count".into());
            }
            let n = n as usize;
            if s.len().saturating_mul(n) > 16 * 1024 * 1024 {
                return Err("repeat result too large".into());
            }
            Ok(Value::Str(s.repeat(n)))
        }
        "join" => {
            let list = to_list(arg(0)?)?;
            let sep = to_str(arg(1)?)?;
            let mut out = String::new();
            for (i, item) in list.iter().enumerate() {
                if i > 0 {
                    out.push_str(&sep);
                }
                out.push_str(&to_str(item)?);
            }
            Ok(Value::Str(out))
        }
        "indexOf" => {
            let s = to_str(arg(0)?)?;
            let sub = to_str(arg(1)?)?;
            Ok(Value::Int(s.find(&sub).map(|i| i as i64).unwrap_or(-1)))
        }
        "lastIndexOf" => {
            let s = to_str(arg(0)?)?;
            let sub = to_str(arg(1)?)?;
            Ok(Value::Int(s.rfind(&sub).map(|i| i as i64).unwrap_or(-1)))
        }
        "hasPrefix" | "startsWith" => {
            Ok(Value::Bool(to_str(arg(0)?)?.starts_with(&to_str(arg(1)?)?)))
        }
        "hasSuffix" | "endsWith" => Ok(Value::Bool(to_str(arg(0)?)?.ends_with(&to_str(arg(1)?)?))),
        "contains" => Ok(Value::Bool(to_str(arg(0)?)?.contains(&to_str(arg(1)?)?))),
        "matches" => {
            let s = to_str(arg(0)?)?;
            match regex {
                Some(re) => Ok(Value::Bool(re.is_match(&s))),
                None => {
                    let pattern = to_str(arg(1)?)?;
                    let re = Regex::new(&pattern)
                        .map_err(|e| format!("invalid regex {pattern:?}: {e}"))?;
                    Ok(Value::Bool(re.is_match(&s)))
                }
            }
        }
        "min" | "max" => {
            let mut values: Vec<Value> = if args.len() == 1 {
                match &args[0] {
                    Value::List(items) => items.clone(),
                    Value::Range(..) => to_list(&args[0])?,
                    other => vec![other.clone()],
                }
            } else {
                args.clone()
            };
            if values.is_empty() {
                return Err(format!("invalid argument for {name}: empty array"));
            }
            let want_max = name == "max";
            let mut best = values.remove(0);
            for v in values {
                let ord = value_cmp(&v, &best)?;
                if (want_max && ord > 0) || (!want_max && ord < 0) {
                    best = v;
                }
            }
            Ok(best)
        }
        "sum" | "mean" | "median" => {
            let items = to_list(arg(0)?)?;
            let mut ints = Vec::with_capacity(items.len());
            let mut all_int = true;
            for item in &items {
                match item {
                    Value::Int(i) => ints.push(*i as f64),
                    Value::Float(f) => {
                        all_int = false;
                        ints.push(*f);
                    }
                    other => {
                        return Err(format!(
                            "invalid argument for {name} (type {})",
                            other.type_name()
                        ));
                    }
                }
            }
            match name {
                "sum" => {
                    let total: f64 = ints.iter().sum();
                    if all_int {
                        Ok(Value::Int(ints.iter().map(|f| *f as i64).sum()))
                    } else {
                        Ok(Value::Float(total))
                    }
                }
                "mean" => {
                    if ints.is_empty() {
                        return Err("invalid argument for mean: empty array".into());
                    }
                    Ok(Value::Float(ints.iter().sum::<f64>() / ints.len() as f64))
                }
                _ => {
                    if ints.is_empty() {
                        return Err("invalid argument for median: empty array".into());
                    }
                    ints.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    let mid = ints.len() / 2;
                    let m = if ints.len() % 2 == 0 {
                        (ints[mid - 1] + ints[mid]) / 2.0
                    } else {
                        ints[mid]
                    };
                    Ok(Value::Float(m))
                }
            }
        }
        "first" | "last" => match arg(0)? {
            Value::List(items) => {
                let item = if name == "first" {
                    items.first()
                } else {
                    items.last()
                };
                Ok(item.cloned().unwrap_or(Value::Nil))
            }
            Value::Str(s) => {
                let ch = if name == "first" {
                    s.chars().next()
                } else {
                    s.chars().last()
                };
                Ok(ch.map(|c| Value::Str(c.to_string())).unwrap_or(Value::Nil))
            }
            Value::Range(..) => {
                let items = to_list(arg(0)?)?;
                let item = if name == "first" {
                    items.first()
                } else {
                    items.last()
                };
                Ok(item.cloned().unwrap_or(Value::Nil))
            }
            other => Err(format!(
                "invalid argument for {name} (type {})",
                other.type_name()
            )),
        },
        "get" => {
            let target = arg(0)?;
            let key = arg(1)?;
            let default = args.get(2).cloned().unwrap_or(Value::Nil);
            match target {
                Value::Map(pairs) => {
                    let key = to_str(key)?;
                    Ok(pairs
                        .iter()
                        .find(|(k, _)| k == &key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or(default))
                }
                Value::List(items) => {
                    let i = to_int(key)?;
                    let len = items.len() as i64;
                    let i = if i < 0 { len + i } else { i };
                    Ok(if i >= 0 && i < len {
                        items[i as usize].clone()
                    } else {
                        default
                    })
                }
                Value::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let i = to_int(key)?;
                    let len = chars.len() as i64;
                    let i = if i < 0 { len + i } else { i };
                    Ok(if i >= 0 && i < len {
                        Value::Str(chars[i as usize].to_string())
                    } else {
                        default
                    })
                }
                other => Err(format!(
                    "invalid argument for get (type {})",
                    other.type_name()
                )),
            }
        }
        "take" => {
            let n = to_int(arg(1)?)?;
            match arg(0)? {
                Value::List(items) => {
                    let out = if n >= 0 {
                        items.iter().take(n as usize).cloned().collect()
                    } else {
                        let k = (-n) as usize;
                        let start = items.len().saturating_sub(k);
                        items[start..].to_vec()
                    };
                    Ok(Value::List(out))
                }
                Value::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let out: String = if n >= 0 {
                        chars.iter().take(n as usize).collect()
                    } else {
                        let k = (-n) as usize;
                        let start = chars.len().saturating_sub(k);
                        chars[start..].iter().collect()
                    };
                    Ok(Value::Str(out))
                }
                other => Err(format!(
                    "invalid argument for take (type {})",
                    other.type_name()
                )),
            }
        }
        "keys" => match arg(0)? {
            Value::Map(pairs) => Ok(Value::List(
                pairs.iter().map(|(k, _)| Value::Str(k.clone())).collect(),
            )),
            other => Err(format!(
                "invalid argument for keys (type {})",
                other.type_name()
            )),
        },
        "values" => match arg(0)? {
            Value::Map(pairs) => Ok(Value::List(pairs.iter().map(|(_, v)| v.clone()).collect())),
            other => Err(format!(
                "invalid argument for values (type {})",
                other.type_name()
            )),
        },
        "reverse" => match arg(0)? {
            Value::List(items) => {
                let mut out = items.clone();
                out.reverse();
                Ok(Value::List(out))
            }
            Value::Str(s) => Ok(Value::Str(s.chars().rev().collect())),
            other => Err(format!(
                "invalid argument for reverse (type {})",
                other.type_name()
            )),
        },
        "uniq" => {
            let items = to_list(arg(0)?)?;
            let mut out: Vec<Value> = Vec::new();
            for item in items {
                if !out.iter().any(|existing| value_eq(existing, &item)) {
                    out.push(item);
                }
            }
            Ok(Value::List(out))
        }
        "concat" => {
            let mut out = Vec::new();
            for a in &args {
                out.extend(to_list(a)?);
            }
            Ok(Value::List(out))
        }
        "flatten" => {
            let items = to_list(arg(0)?)?;
            let mut out = Vec::new();
            for item in items {
                match item {
                    Value::List(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Ok(Value::List(out))
        }
        "sort" => {
            let mut items = to_list(arg(0)?)?;
            let mut err = None;
            items.sort_by(|a, b| match value_cmp(a, b) {
                Ok(ord) => ord.cmp(&0),
                Err(e) => {
                    err = Some(e);
                    std::cmp::Ordering::Equal
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            Ok(Value::List(items))
        }
        "toJSON" => Ok(Value::Str(
            serde_json::to_string(&value_to_json(arg(0)?)?).map_err(|e| e.to_string())?,
        )),
        "fromJSON" => {
            let s = to_str(arg(0)?)?;
            let v: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| format!("invalid JSON: {e}"))?;
            Ok(json_to_value(&v))
        }
        "toBase64" => {
            use base64::Engine as _;
            let s = to_str(arg(0)?)?;
            Ok(Value::Str(
                base64::engine::general_purpose::STANDARD.encode(s.as_bytes()),
            ))
        }
        "fromBase64" => {
            use base64::Engine as _;
            let s = to_str(arg(0)?)?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(s.as_bytes())
                .map_err(|e| format!("invalid base64: {e}"))?;
            Ok(Value::Str(String::from_utf8_lossy(&bytes).into_owned()))
        }
        other => Err(format!("unknown function {other}")),
    }
}

fn format_value(v: &Value) -> String {
    match v {
        Value::Nil => "<nil>".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if f.fract() == 0.0 && f.is_finite() {
                format!("{f:.0}")
            } else {
                f.to_string()
            }
        }
        Value::Str(s) => s.clone(),
        Value::List(items) => format!(
            "[{}]",
            items.iter().map(format_value).collect::<Vec<_>>().join(" ")
        ),
        Value::Range(a, b) => {
            let items: Vec<Value> = if b >= a {
                (*a..=*b).map(Value::Int).collect()
            } else {
                Vec::new()
            };
            format_value(&Value::List(items))
        }
        Value::Map(pairs) => format!(
            "map[{}]",
            pairs
                .iter()
                .map(|(k, v)| format!("{k}:{}", format_value(v)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        other => other.type_name().to_owned(),
    }
}

fn split_n(s: &str, sep: &str, n: Option<i64>, after: bool) -> Vec<String> {
    if let Some(0) = n {
        return Vec::new();
    }
    if sep.is_empty() {
        let mut out: Vec<String> = if after {
            s.chars().map(|c| c.to_string()).collect()
        } else {
            s.chars().map(|c| c.to_string()).collect()
        };
        if let Some(n) = n
            && n > 0
            && out.len() > n as usize
        {
            let rest: String = out.drain(n as usize - 1..).collect();
            out.push(rest);
        }
        return out;
    }
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        if let Some(n) = n
            && n > 0
            && out.len() as i64 + 1 >= n
        {
            out.push(rest.to_owned());
            return out;
        }
        match rest.find(sep) {
            Some(idx) => {
                let end = if after { idx + sep.len() } else { idx };
                out.push(rest[..end].to_owned());
                rest = &rest[idx + sep.len()..];
            }
            None => {
                out.push(rest.to_owned());
                return out;
            }
        }
    }
}

fn replace_n(s: &str, old: &str, new: &str, n: i64) -> String {
    if n == 0 {
        return s.to_owned();
    }
    let mut out = String::new();
    let mut rest = s;
    let mut count = 0i64;
    loop {
        if n > 0 && count >= n {
            out.push_str(rest);
            return out;
        }
        match rest.find(old) {
            Some(idx) => {
                out.push_str(&rest[..idx]);
                out.push_str(new);
                rest = &rest[idx + old.len()..];
                count += 1;
            }
            None => {
                out.push_str(rest);
                return out;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoMatchers;

    impl MatcherFactory for NoMatchers {
        fn compile_matcher(
            &mut self,
            kind: MatcherKind,
            pattern: &str,
        ) -> Result<MatcherRef, String> {
            Err(format!("unexpected matcher {} {pattern}", kind.name()))
        }
    }

    fn env() -> RequestEnv {
        RequestEnv {
            proto: "tcp".into(),
            host: "www.example.com".into(),
            port: 443,
            ipv4: Some("1.2.3.4".parse().unwrap()),
            ipv6: Some("2001:db8::1".parse().unwrap()),
            auth_id: "alice".into(),
            client_ip: Some("10.0.0.1".parse().unwrap()),
            client_port: 1234,
        }
    }

    fn eval(src: &str, e: &RequestEnv) -> bool {
        CompiledExpr::compile(src, &mut NoMatchers)
            .unwrap_or_else(|err| panic!("compile {src:?}: {err}"))
            .eval(e)
    }

    fn compile_err(src: &str) -> String {
        match CompiledExpr::compile(src, &mut NoMatchers) {
            Ok(_) => panic!("expected {src:?} to fail"),
            Err(err) => err,
        }
    }

    #[test]
    fn literals_and_operators() {
        let e = env();
        assert!(eval("true", &e));
        assert!(!eval("false", &e));
        assert!(eval("1 + 2 == 3", &e));
        assert!(eval("2 * 3 + 4 == 10", &e));
        assert!(eval("2 ** 3 == 8", &e));
        assert!(eval("7 % 3 == 1", &e));
        assert!(eval("7 / 2 == 3.5", &e));
        assert!(eval("\"a\" + \"b\" == \"ab\"", &e));
        assert!(eval("1 < 2 && 2 <= 2 && 3 > 2 && 3 >= 3", &e));
        assert!(eval("1 != 2 && !(1 == 2)", &e));
        assert!(eval("nil == nil", &e));
        assert!(eval("0x10 == 16", &e));
        assert!(eval("1_000 == 1000", &e));
        assert!(eval("-5 < 0", &e));
        assert!(eval("not false", &e));
        assert!(eval("true and not false or false", &e));
    }

    #[test]
    fn env_fields() {
        let e = env();
        assert!(eval("proto == \"tcp\"", &e));
        assert!(eval("dst.host == \"www.example.com\"", &e));
        assert!(eval("dst.port == 443", &e));
        assert!(eval("dst.ipv4 == \"1.2.3.4\"", &e));
        assert!(eval("dst.ipv6 == \"2001:db8::1\"", &e));
        assert!(eval("auth.id == \"alice\"", &e));
        assert!(eval("client.ip == \"10.0.0.1\"", &e));
        assert!(eval("client.port == 1234", &e));
        assert!(eval("client?.ip == \"10.0.0.1\"", &e));
        assert!(eval("$env.auth.id == \"alice\"", &e));
        assert!(eval("$env.dst.port == 443", &e));
        assert!(eval("let c = client; c.ip == \"10.0.0.1\"", &e));
        assert!(eval("let d = dst; d.port == 443", &e));
    }

    #[test]
    fn in_and_ranges() {
        let e = env();
        assert!(eval("dst.port in 400..500", &e));
        assert!(!eval("dst.port in 1..100", &e));
        assert!(eval("dst.port not in 1..100", &e));
        assert!(eval("auth.id in [\"bob\", \"alice\"]", &e));
        assert!(eval("auth.id not in [\"bob\", \"carol\"]", &e));
        assert!(eval("\"host\" in dst", &e));
        assert!(eval("\"port\" in dst", &e));
        assert!(eval("\"id\" in auth", &e));
        assert!(eval("\"proto\" in $env", &e));
        assert!(eval("proto in {\"tcp\": 1, \"udp\": 2}", &e));
        assert!(eval("2 in [1, 2, 3]", &e));
    }

    #[test]
    fn strings_and_infix() {
        let e = env();
        assert!(eval("dst.host endsWith \".example.com\"", &e));
        assert!(eval("dst.host startsWith \"www.\"", &e));
        assert!(eval("dst.host contains \"example\"", &e));
        assert!(eval("dst.host matches \"^www\\\\..*\\\\.com$\"", &e));
        assert!(eval("dst.host not endsWith \".org\"", &e));
        assert!(eval("startsWith(dst.host, \"www\")", &e));
        assert!(eval("endsWith(dst.host, \".com\")", &e));
        assert!(eval("contains(dst.host, \"xam\")", &e));
        assert!(eval("matches(dst.host, \"example\")", &e));
        assert!(eval("dst.host.endsWith(\".com\")", &e));
        assert!(eval("dst.host | upper() == \"WWW.EXAMPLE.COM\"", &e));
        assert!(eval("auth.id.upper() == \"ALICE\"", &e));
        assert!(eval("lower(\"ABC\") == \"abc\"", &e));
        assert!(eval("trim(\"  x  \") == \"x\"", &e));
        assert!(eval("trimPrefix(\"prefix-x\", \"prefix-\") == \"x\"", &e));
        assert!(eval("trimSuffix(\"x-suffix\", \"-suffix\") == \"x\"", &e));
    }

    #[test]
    fn builtins() {
        let e = env();
        assert!(eval("len(dst.host) == 15", &e));
        assert!(eval("len([1, 2, 3]) == 3", &e));
        assert!(eval("len(1..5) == 5", &e));
        assert!(eval("int(\"5\") > 0", &e));
        assert!(eval("float(\"1.5\") == 1.5", &e));
        assert!(eval("string(443) == \"443\"", &e));
        assert!(eval("abs(-3) == 3", &e));
        assert!(eval("ceil(1.2) == 2.0", &e));
        assert!(eval("floor(1.8) == 1.0", &e));
        assert!(eval("round(1.6) == 2.0", &e));
        assert!(eval("split(\"a,b,c\", \",\")[1] == \"b\"", &e));
        assert!(eval("join([\"a\", \"b\"], \"-\") == \"a-b\"", &e));
        assert!(eval("replace(\"aaa\", \"a\", \"b\", 2) == \"bba\"", &e));
        assert!(eval("repeat(\"ab\", 2) == \"abab\"", &e));
        assert!(eval("indexOf(\"hello\", \"ll\") == 2", &e));
        assert!(eval("lastIndexOf(\"hello\", \"l\") == 3", &e));
        assert!(eval("hasPrefix(\"hello\", \"he\")", &e));
        assert!(eval("hasSuffix(\"hello\", \"lo\")", &e));
        assert!(eval("min(3, 1, 2) == 1", &e));
        assert!(eval("max([3, 1, 2]) == 3", &e));
        assert!(eval("sum([1, 2, 3]) == 6", &e));
        assert!(eval("mean([1, 2, 3]) == 2.0", &e));
        assert!(eval("median([1, 2, 3, 4]) == 2.5", &e));
        assert!(eval("first([1, 2, 3]) == 1", &e));
        assert!(eval("last([1, 2, 3]) == 3", &e));
        assert!(eval("get({\"a\": 1}, \"a\") == 1", &e));
        assert!(eval("take([1, 2, 3], 2) == [1, 2]", &e));
        assert!(eval("keys({\"a\": 1}) == [\"a\"]", &e));
        assert!(eval("values({\"a\": 1}) == [1]", &e));
        assert!(eval("reverse([1, 2]) == [2, 1]", &e));
        assert!(eval("uniq([1, 1, 2]) == [1, 2]", &e));
        assert!(eval("concat([1], [2, 3]) == [1, 2, 3]", &e));
        assert!(eval("flatten([[1], [2, 3]]) == [1, 2, 3]", &e));
        assert!(eval("sort([3, 1, 2]) == [1, 2, 3]", &e));
        assert!(eval("toJSON({\"a\": 1}) == \"{\\\"a\\\":1}\"", &e));
        assert!(eval("fromJSON(\"[1,2]\")[1] == 2", &e));
        assert!(eval("fromBase64(toBase64(\"hi\")) == \"hi\"", &e));
        assert!(eval("type(1) == \"int\"", &e));
        assert!(eval("type(\"x\") == \"string\"", &e));
    }

    #[test]
    fn let_ternary_elvis_coalesce() {
        let e = env();
        assert!(eval("let x = 5; x > 3", &e));
        assert!(eval("let x = 1; let y = 2; x + y == 3", &e));
        assert!(eval("dst.port == 443 ? true : false", &e));
        assert!(eval("dst.port == 80 ? true : false == false", &e));
        assert!(eval(
            "(dst.host ?: \"fallback\") == \"www.example.com\"",
            &e
        ));
        assert!(eval("nil ?? \"x\" == \"x\"", &e));
        assert!(eval("(let x = 1; x == 1) && true", &e));
        assert!(!eval("let n = int(auth.id); n > 0", &e)); // runtime error -> no match
        let e2 = RequestEnv {
            auth_id: "5".into(),
            ..e.clone()
        };
        assert!(eval("let n = int(auth.id); n > 0", &e2));
    }

    #[test]
    fn runtime_error_is_no_match() {
        let e = RequestEnv {
            auth_id: "not a number".into(),
            ..env()
        };
        let compiled = CompiledExpr::compile("int(auth.id) > 0", &mut NoMatchers).unwrap();
        assert!(!compiled.eval(&e));
        assert!(compiled.eval_result(&e).is_err());
        // Short-circuit avoids the runtime error.
        let compiled = CompiledExpr::compile("false && int(auth.id) > 0", &mut NoMatchers).unwrap();
        assert!(!compiled.eval(&e));
        let compiled = CompiledExpr::compile("true || int(auth.id) > 0", &mut NoMatchers).unwrap();
        assert!(compiled.eval(&e));
    }

    #[test]
    fn compile_errors() {
        assert!(compile_err("auth.idd == \"x\"").contains("has no field idd"));
        assert!(compile_err("user == \"x\"").contains("unknown name user"));
        assert!(compile_err("\"x\"").contains("expected bool"));
        assert!(compile_err("auth.id == ").contains("unexpected token"));
        assert!(compile_err("now().Hour() > 1").contains("now"));
        assert!(compile_err("date(\"x\")").contains("date"));
        assert!(compile_err("dst.port == \"443\"").contains("mismatched types"));
        assert!(compile_err("1 && true").contains("mismatched types"));
        assert!(compile_err("dst.port in \"123\"").contains("mismatched types"));
        assert!(compile_err("all([1, 2], true)").contains("all"));
        assert!(compile_err("foo(1)").contains("unknown name foo"));
        assert!(compile_err("dst.port matches \"(\"").contains("invalid regex"));
        assert!(compile_err("let x = 1; x").contains("expected bool"));
        assert!(CompiledExpr::compile("dst?.port == 443", &mut NoMatchers).is_ok());
    }

    #[test]
    fn always_true_detection() {
        let compiled = CompiledExpr::compile("true", &mut NoMatchers).unwrap();
        assert!(compiled.is_always_true());
        let compiled = CompiledExpr::compile("dst.port == 443", &mut NoMatchers).unwrap();
        assert!(!compiled.is_always_true());
    }
}
