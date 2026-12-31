//! Splits a host shell command into the programs it starts, for the agent hooks. Reads POSIX
//! shell and PowerShell: quotes, substitutions, redirects, here-documents, comments and blocks.
//! It never fails: a quote without a partner is an ordinary character, so it cannot hide the
//! rest of the command.

/// Substitutions nested deeper than this are not read.
const MAX_DEPTH: usize = 16;
pub const MAX_NESTING: usize = 8;
pub const TOO_DEEP: &str = "commands nested too deeply to check";

#[derive(Debug, Default)]
pub struct Command {
    /// The program and its arguments without quotes. A substitution is written as `$()`.
    pub words: Vec<String>,
    /// Files opened with `<`.
    pub reads: Vec<String>,
    /// Here-documents and here-strings.
    pub stdin: Vec<String>,
    /// Commands in `$(...)`, backticks, `<(...)` and PowerShell's `(...)` arguments.
    pub nested: Vec<Command>,
    /// Whether the command before it pipes into it.
    pub piped: bool,
    pub depth_exceeded: bool,
}

fn mark_unchecked(commands: &mut Vec<Command>) {
    if !commands.last().is_some_and(|c| c.depth_exceeded) {
        commands.push(Command {
            depth_exceeded: true,
            ..Command::default()
        });
    }
}

pub fn parse(text: &str) -> Vec<Command> {
    Parser::new(text, 0).list(false)
}

pub fn is_shell(name: &str) -> bool {
    matches!(
        name,
        "bash"
            | "sh"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "su"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "eval"
            | "iex"
            | "invoke-expression"
    )
}

pub fn inspect_script(
    command: &Command,
    name: &str,
    args: &[String],
    mut inspect: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    if matches!(name, "eval" | "iex" | "invoke-expression") {
        return inspect(&args.join(" "));
    }
    let windows = matches!(name, "cmd" | "pwsh" | "powershell");
    let script = args.iter().position(|arg| {
        if windows {
            matches!(
                arg.to_ascii_lowercase().as_str(),
                "/c" | "/k" | "-c" | "-command"
            )
        } else {
            arg.strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('c'))
        }
    });
    match script {
        Some(at) if windows => inspect(&args[at + 1..].join(" ")),
        Some(at) => inspect(args.get(at + 1)?),
        None => command.stdin.iter().find_map(|text| inspect(text)),
    }
}

/// The lowercase name of a program without its directory and Windows extension.
pub fn program(word: &str) -> String {
    let base = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    base
}

/// Programs that start another program: their options that take a value, and how many operands
/// come before that program.
const WRAPPERS: &[(&str, &[&str], usize)] = &[
    ("sudo", &["-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"], 0),
    ("doas", &["-u", "-C"], 0),
    ("env", &["-u", "-C", "--unset", "--chdir"], 0),
    ("time", &["-f", "-o"], 0),
    ("nice", &["-n"], 0),
    ("ionice", &["-c", "-n"], 0),
    ("nohup", &[], 0),
    ("command", &[], 0),
    ("builtin", &[], 0),
    ("exec", &["-a"], 0),
    ("timeout", &["-s", "-k", "--signal", "--kill-after"], 1),
    ("gtimeout", &["-s", "-k", "--signal", "--kill-after"], 1),
    ("stdbuf", &["-i", "-o", "-e"], 0),
    ("setsid", &[], 0),
    ("caffeinate", &["-t", "-w"], 0),
    ("unbuffer", &[], 0),
    ("flock", &["-w", "-E"], 1),
    (
        "xargs",
        &["-n", "-P", "-I", "-L", "-d", "-a", "-s", "-E"],
        0,
    ),
    ("watch", &["-n", "--interval"], 0),
    ("entr", &[], 0),
    ("corepack", &[], 0),
    ("cross-env", &[], 0),
    ("dotenv", &["-e", "-f"], 0),
    ("start-process", &[], 0),
];

const KEYWORDS: [&str; 11] = [
    "if", "then", "else", "elif", "while", "until", "do", "!", "coproc", "{", "=",
];

/// `words` from the program that does the work: without shell keywords, assignments and
/// programs such as `sudo` or `timeout 60` in front of it.
pub fn unwrap(mut words: &[String]) -> &[String] {
    while let Some(word) = words.first() {
        // PowerShell: `$out = npm ci`.
        let variable = word.starts_with('$') && words.get(1).is_some_and(|next| next == "=");
        if variable || is_assignment(word) || KEYWORDS.contains(&word.as_str()) {
            words = &words[1..];
            continue;
        }
        let name = program(word);
        let Some((_, valued, operands)) = WRAPPERS.iter().find(|wrapper| wrapper.0 == name) else {
            break;
        };
        let wrapped = words;
        words = &words[1..];
        // `command -v npm` looks a program up without starting it.
        if name == "command" && words.first().is_some_and(|w| w == "-v" || w == "-V") {
            return &[];
        }
        while let Some(flag) = words.first().filter(|word| word.starts_with('-')) {
            let skip = 1 + usize::from(valued.contains(&flag.as_str()));
            words = words.get(skip..).unwrap_or_default();
        }
        // Without a program, env prints variables rather than wrapping another command.
        if name == "env" && words.iter().all(|arg| is_assignment(arg)) {
            return wrapped;
        }
        words = words.get(*operands..).unwrap_or_default();
    }
    words
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Where the next word belongs.
#[derive(Default)]
enum Slot {
    #[default]
    Argument,
    Discard,
    Read,
    HereString,
    HereDocument {
        tabs: bool,
    },
}

/// A here-document whose body starts after the current line.
struct HereDocument {
    command: usize,
    slot: usize,
    end: String,
    tabs: bool,
    expand: bool,
}

/// The commands read so far, and the one being read.
#[derive(Default)]
struct List {
    done: Vec<Command>,
    now: Command,
    word: Option<String>,
    quoted: bool,
    slot: Slot,
    documents: Vec<HereDocument>,
}

impl List {
    fn push(&mut self, text: &str) {
        self.word.get_or_insert_with(String::new).push_str(text);
    }

    fn end_word(&mut self) {
        let quoted = std::mem::take(&mut self.quoted);
        let Some(word) = self.word.take() else {
            return;
        };
        match std::mem::take(&mut self.slot) {
            Slot::Argument => self.now.words.push(word),
            Slot::Discard => {}
            Slot::Read => self.now.reads.push(word),
            Slot::HereString => self.now.stdin.push(word),
            Slot::HereDocument { tabs } => {
                self.documents.push(HereDocument {
                    command: self.done.len(),
                    slot: self.now.stdin.len(),
                    end: word,
                    tabs,
                    expand: !quoted,
                });
                self.now.stdin.push(String::new());
            }
        }
    }

    fn end_command(&mut self, piped: bool) {
        self.end_word();
        self.slot = Slot::Argument;
        let now = &self.now;
        let empty = now.words.is_empty()
            && now.reads.is_empty()
            && now.stdin.is_empty()
            && now.nested.is_empty();
        // A line break or `(` after `|` does not end the pipeline.
        let piped = piped || (empty && now.piped);
        let now = std::mem::take(&mut self.now);
        self.now.piped = piped;
        if !empty {
            self.done.push(now);
        }
    }

    /// The word before a redirect: `2` in `2>file` is not an argument, `a` in `a>file` is.
    fn redirect(&mut self, slot: Slot) {
        let descriptor = self
            .word
            .as_deref()
            .is_some_and(|word| word == "*" || word.bytes().all(|b| b.is_ascii_digit()));
        if descriptor && !self.quoted {
            self.word = None;
        }
        self.end_word();
        self.slot = slot;
    }
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
    /// Set once a double quote or here-string has no partner, so the text is read only once more.
    lone_quote: bool,
    lone_here_string: bool,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, depth: usize) -> Self {
        Self {
            text,
            at: 0,
            depth,
            lone_quote: false,
            lone_here_string: false,
        }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next(&mut self) -> Option<char> {
        let next = self.peek()?;
        self.at += next.len_utf8();
        Some(next)
    }

    fn eat(&mut self, text: &str) -> bool {
        let found = self.rest().starts_with(text);
        if found {
            self.at += text.len();
        }
        found
    }

    /// Commands up to the end of the text, or up to the `)` of the substitution they are in.
    fn list(&mut self, nested: bool) -> Vec<Command> {
        let mut list = List::default();
        let (mut parens, mut braces) = (0usize, 0usize);
        while let Some(c) = self.next() {
            match c {
                ' ' | '\t' | '\r' => list.end_word(),
                '\n' => {
                    list.end_command(false);
                    self.here_documents(&mut list);
                }
                ';' => list.end_command(false),
                '#' if list.word.is_none() => {
                    self.at += self.rest().find('\n').unwrap_or(self.rest().len());
                }
                '&' if self.eat(">") => {
                    self.eat(">");
                    list.end_word();
                    list.slot = Slot::Discard;
                }
                '&' => {
                    self.eat("&");
                    list.end_command(false);
                }
                '|' => {
                    let or = self.eat("|");
                    self.eat("&");
                    list.end_command(!or);
                }
                '(' if list.word.is_none() && list.now.words.is_empty() => {
                    parens += 1;
                    list.end_command(false);
                }
                '(' => {
                    list.end_word();
                    self.substitute(&mut list);
                }
                ')' if nested && parens == 0 => break,
                ')' => {
                    parens = parens.saturating_sub(1);
                    list.end_command(false);
                }
                '<' if self.eat("(") => {
                    list.end_word();
                    self.substitute(&mut list);
                }
                '<' if self.eat("<<") => list.redirect(Slot::HereString),
                '<' if self.eat("<") => {
                    let tabs = self.eat("-");
                    let word = self.rest().trim_start_matches([' ', '\t']);
                    // `$((1 << 2))` is arithmetic.
                    let document =
                        word.starts_with(|c: char| c.is_alphabetic() || "_'\"\\".contains(c));
                    list.redirect(if document {
                        Slot::HereDocument { tabs }
                    } else {
                        Slot::Discard
                    });
                }
                '<' => {
                    let duplicate = self.eat("&");
                    list.redirect(if duplicate { Slot::Discard } else { Slot::Read });
                }
                '>' if self.eat("(") => {
                    list.end_word();
                    self.substitute(&mut list);
                }
                '>' => {
                    let _ = self.eat(">") || self.eat("|");
                    self.eat("&");
                    list.redirect(Slot::Discard);
                }
                '\'' => {
                    if let Some(end) = self.rest().find('\'') {
                        list.push(&self.rest()[..end]);
                        list.quoted = true;
                        self.at += end + 1;
                    } else {
                        list.push("'");
                    }
                }
                '"' if !self.lone_quote => {
                    let start = self.at;
                    let (mut text, mut commands) = (String::new(), Vec::new());
                    if self.expand(Some('"'), &mut text, &mut commands) {
                        list.push(&text);
                        list.quoted = true;
                        list.now.nested.append(&mut commands);
                    } else {
                        self.lone_quote = true;
                        self.at = start;
                        list.push("\"");
                    }
                }
                '@' if list.word.is_none() && !self.lone_here_string => {
                    let expandable = self.peek() == Some('"');
                    match self.here_string() {
                        Some(body) if expandable => {
                            let mut text = String::new();
                            Parser::new(body, self.depth + 1).expand(
                                None,
                                &mut text,
                                &mut list.now.nested,
                            );
                            list.push(&text);
                        }
                        Some(text) => list.push(text),
                        None => list.push("@"),
                    }
                }
                '`' => {
                    if self.eat("\n") || self.eat("\r\n") {
                        list.end_word();
                    } else {
                        let mut text = String::new();
                        self.backtick(&mut text, &mut list.now.nested);
                        list.push(&text);
                    }
                }
                '$' if self.eat("(") => self.substitute(&mut list),
                '$' if self.eat("{") => {
                    braces += 1;
                    list.push("${");
                }
                // `$'...'` and `$"..."` are quoted text.
                '$' if matches!(self.peek(), Some('\'' | '"')) => {}
                '}' if braces > 0 => {
                    braces -= 1;
                    list.push("}");
                }
                '{' | '}' => match (c == '{').then(|| self.brace_word()).flatten() {
                    Some(text) => {
                        list.push("{");
                        list.push(text);
                    }
                    None => list.end_command(false),
                },
                '\\' => {
                    let starts_word = list.word.is_none();
                    match self.peek() {
                        _ if self.eat("\n") || self.eat("\r\n") => {}
                        Some(next) if " \"'`$|&<>()#\\{}".contains(next) => {
                            self.at += 1;
                            list.push(next.encode_utf8(&mut [0; 4]));
                        }
                        // `\npm` runs npm without its alias.
                        Some(next) if starts_word && next.is_ascii_alphabetic() => {}
                        _ => list.push("\\"),
                    }
                }
                _ => list.push(c.encode_utf8(&mut [0; 4])),
            }
        }
        list.end_command(false);
        list.done
    }

    /// The commands of a substitution whose opening parenthesis was just read.
    fn substitute(&mut self, list: &mut List) {
        list.push("$()");
        self.nested(&mut list.now.nested);
    }

    fn nested(&mut self, commands: &mut Vec<Command>) {
        if self.depth < MAX_DEPTH {
            self.depth += 1;
            commands.append(&mut self.list(true));
            self.depth -= 1;
        } else {
            mark_unchecked(commands);
        }
    }

    /// Reads double-quoted text up to `end` into `text`. Returns false when `end` is missing.
    fn expand(
        &mut self,
        end: Option<char>,
        text: &mut String,
        commands: &mut Vec<Command>,
    ) -> bool {
        while let Some(c) = self.next() {
            match c {
                _ if Some(c) == end => return true,
                '\\' => match self.peek() {
                    Some('\n') => self.at += 1,
                    Some(next @ ('$' | '`' | '"' | '\\')) => {
                        self.at += 1;
                        text.push(next);
                    }
                    _ => text.push('\\'),
                },
                '$' if self.eat("(") => {
                    text.push_str("$()");
                    self.nested(commands);
                }
                '`' => self.backtick(text, commands),
                _ => text.push(c),
            }
        }
        end.is_none()
    }

    /// A command between backticks, whose first one was just read.
    fn backtick(&mut self, text: &mut String, commands: &mut Vec<Command>) {
        let mut inner = String::new();
        let mut chars = self.rest().char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '`' => {
                    self.at += at + 1;
                    text.push_str("$()");
                    if self.depth < MAX_DEPTH {
                        commands.append(&mut Parser::new(&inner, self.depth + 1).list(false));
                    } else {
                        mark_unchecked(commands);
                    }
                    return;
                }
                '\\' => match chars.next() {
                    Some((_, '`')) => inner.push('`'),
                    Some((_, next)) => inner.extend(['\\', next]),
                    None => {}
                },
                _ => inner.push(c),
            }
        }
        text.push('`');
    }

    /// The body of a PowerShell here-string (`@'` to `'@` on lines of their own).
    fn here_string(&mut self) -> Option<&'a str> {
        let rest = self.rest();
        let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let body = rest[1..].trim_start_matches('\r');
        if !body.starts_with('\n') {
            return None;
        }
        let end = body.find(&format!("\n{quote}@"));
        self.lone_here_string = end.is_none();
        self.at += rest.len() - body.len() + end? + 3;
        Some(&body[..end?])
    }

    /// The rest of `{}`, `{a,b}` or `@{1}`: a brace group without spaces is part of a word, any
    /// other brace starts or ends a block.
    fn brace_word(&mut self) -> Option<&'a str> {
        let rest = self.rest();
        let end = rest
            .bytes()
            .take(200)
            .position(|b| matches!(b, b'}' | b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{'))?;
        let text = rest.get(..end + 1).filter(|text| text.ends_with('}'))?;
        self.at += text.len();
        Some(text)
    }

    fn here_documents(&mut self, list: &mut List) {
        for document in std::mem::take(&mut list.documents) {
            let start = self.at;
            let mut end = self.text.len();
            while self.at < self.text.len() {
                let line = self.rest().split_inclusive('\n').next().unwrap_or_default();
                let line_start = self.at;
                self.at += line.len();
                let line = line.trim_end_matches(['\r', '\n']);
                let tabs = if document.tabs { '\t' } else { '\n' };
                if line.trim_start_matches(tabs) == document.end {
                    end = line_start;
                    break;
                }
            }
            let body = &self.text[start..end];
            let command = &mut list.done[document.command];
            command.stdin[document.slot] = body.to_string();
            if document.expand {
                Parser::new(body, self.depth + 1).expand(
                    None,
                    &mut String::new(),
                    &mut command.nested,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<Vec<String>> {
        parse(text).into_iter().map(|c| c.words).collect()
    }

    #[test]
    fn splits_words_and_commands_like_a_shell() {
        for (text, expected) in [
            (
                "a 'b c' \"d;e\" f\\ g",
                vec![vec!["a", "b c", "d;e", "f g"]],
            ),
            (
                "a && b || c; d & e\nf",
                vec![
                    vec!["a"],
                    vec!["b"],
                    vec!["c"],
                    vec!["d"],
                    vec!["e"],
                    vec!["f"],
                ],
            ),
            ("a >x 2>&1 b &>y >>z", vec![vec!["a", "b"]]),
            (
                "a {} {b,c} d@{1} ${E:-f}",
                vec![vec!["a", "{}", "{b,c}", "d@{1}", "${E:-f}"]],
            ),
            ("a # b\nc#d", vec![vec!["a"], vec!["c#d"]]),
            ("a \"b\\\"c\" 'd", vec![vec!["a", "b\"c", "'d"]]),
            ("a C:\\b\\c.exe", vec![vec!["a", "C:\\b\\c.exe"]]),
            ("a \"$(b)\" `c`", vec![vec!["a", "$()", "$()"]]),
            ("é 'ü' \\ö", vec![vec!["é", "ü", "\\ö"]]),
        ] {
            assert_eq!(words(text), expected, "{text}");
        }
    }

    #[test]
    fn keeps_input_files_documents_and_nested_commands() {
        let list = parse("a < in <<'E' <<-F | b $(c <<< 'd e')\n$(x)\nE\n\t`y`\n\tF\nz");
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].reads, ["in"]);
        assert_eq!(list[0].stdin, ["$(x)\n", "\t`y`\n"]);
        assert_eq!(list[0].nested.len(), 1);
        assert_eq!(list[0].nested[0].words, ["y"]);
        assert!(list[1].piped && !list[2].piped);
        assert_eq!(list[1].nested[0].stdin, ["d e"]);
        assert_eq!(list[2].words, ["z"]);
    }

    #[test]
    fn unwrap_finds_the_program_that_does_the_work() {
        for (text, expected) in [
            ("sudo -u me env -i A=1 nice -n 5 npm ci", "npm ci"),
            ("timeout 5 xargs -n 1 npm ci", "npm ci"),
            ("command -v npm", ""),
            ("env", "env"),
            ("timeout", ""),
            ("A=1", ""),
        ] {
            assert_eq!(unwrap(&parse(text)[0].words).join(" "), expected, "{text}");
        }
    }
}
