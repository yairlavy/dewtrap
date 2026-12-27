//! Follows a value through the variables of one function, so a rule that knows `open(request.args`
//! also sees `path = request.args["p"]` followed by `open(path)`.
//!
//! A line that uses such a variable is matched a second time with the variable replaced by where
//! its value came from. The rules stay the single place that says what is dangerous.
//!
//! shortcut: works on lines and indentation, without a syntax tree. It loses a value that goes
//! through a container, an object field, another function or a call split over several lines, and
//! it does not weigh conditions. Upgrade to tree-sitter with the structure-aware rules.

use crate::rules::{RULES, Scope};
use regex::Regex;
use std::sync::OnceLock;

/// The rules that name a source in their pattern; only these can match a replaced line.
const FLOW_RULES: &[&str] = &[
    "INJ-001", "INJ-002", "INJ-003", "INJ-004", "INJ-010", "INJ-011", "INJ-012", "INJ-013",
    "INJ-015", "INJ-017", "INJ-018", "INJ-024", "INJ-032", "LLM-001", "LLM-002", "LLM-003",
    "LLM-010", "LLM-011", "RAG-002", "AGT-005", "AGT-006", "AGT-007", "AGT-008",
];

/// Variables followed at a time in one file; the oldest is dropped first.
const MAX_VARS: usize = 64;

/// Longer lines are minified or generated code, where following names line by line means nothing.
const MAX_LINE: usize = 2000;

/// Calls that hand their argument on unchanged in meaning. Any other call ends the trail: it may
/// be the check or the conversion that makes the value safe.
const PASSES_ON: &[&str] = &[
    "str",
    "String",
    "unquote",
    "unquote_plus",
    "decodeURIComponent",
    "get",
    "getlist",
    "get_json",
    "json",
    "strip",
    "trim",
    "decode",
    "encode",
    "lower",
    "upper",
    "toLowerCase",
    "toString",
    "loads",
    "parse",
    "format",
    "join",
    "b64decode",
    "toArray",
    "f",
];

struct Var {
    name: String,
    /// What a use of the variable is replaced with. Holds no quote, so it fits into a string.
    source: String,
    indent: usize,
}

/// The variables of the function being read that hold a value from outside.
pub(crate) struct Flow {
    vars: Vec<Var>,
    js: bool,
    /// Between a tool decorator and the end of the parameter list below it.
    tool: Tool,
}

/// The parameters of a function that a model calls are filled in by the model.
#[derive(PartialEq)]
enum Tool {
    No,
    Decorated,
    Parameters,
}

struct Patterns {
    assign: Regex,
    source: Regex,
    model: Regex,
    tool: Regex,
    function: Regex,
    call: Regex,
    check: Regex,
    decorator: Regex,
    parameter: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    #[allow(clippy::expect_used, reason = "cannot fail: built-in patterns, tested")]
    let compile = |p: &str| Regex::new(p).expect("built-in patterns compile");
    P.get_or_init(|| Patterns {
        assign: compile(
            r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]{1,60})?(\+?=)([^=].*)$",
        ),
        source: compile(
            r"(?-u:\b)(request|req)\.(args|form|values|json|get_json|GET|POST|query_params|cookies|headers|query|params|body)(?-u:\b)",
        ),
        model: compile(
            r"\.choices\[0\]\.message\.content|\.output_text(?-u:\b)|\.content\[0\]\.text(?-u:\b)",
        ),
        tool: compile(
            r#"(?-u:\b)(?:args|arguments|tool_input|tool_args|toolInput|toolArgs|(?:tool_call|toolCall|call|block|tool_use)\.(?:args|arguments|input))(?:\[["']|\.get\(["']|\.)(\w+)"#,
        ),
        function: compile(r"^\s*(?:async\s+)?def\s|(?-u:\b)function(?-u:\b)|=>\s*\{\s*$"),
        call: compile(r"([A-Za-z_$][\w$]*)\("),
        decorator: compile(
            r"^\s*@(?:\w+\.)*(?:tool|function_tool|ai_function|kernel_function|beta_tool)(?-u:\b)",
        ),
        // Numbers and flags cannot carry a path, a URL or a command.
        parameter: compile(
            r"(?:^|[(,])\s*([A-Za-z_]\w*)\s*(?::\s*(int|float|bool)?[^,)=]*)?(?:=[^,)]*)?",
        ),
        check: compile(
            r"^\s*(?:\}\s*)?(?:if|elif|else if|assert|while)(?-u:\b).*(?:\sin\s|startswith|startsWith|endswith|endsWith|match\(|test\(|includes\(|is[A-Z_]\w*\(|isdigit|isalnum|valid|allow|safe)",
        ),
    })
}

impl Flow {
    /// `None` for a file whose language is not followed, or that never reads an outside value.
    pub(crate) fn of(scope_path: &str, text: &str) -> Option<Self> {
        let js = Scope::Js.applies(scope_path);
        let p = patterns();
        ((js || Scope::Py.applies(scope_path))
            && (p.source.is_match(text)
                || p.model.is_match(text)
                || p.tool.is_match(text)
                || (!js && text.lines().any(|l| p.decorator.is_match(l)))))
        .then_some(Self {
            vars: Vec::new(),
            js,
            tool: Tool::No,
        })
    }

    /// Indices of the rules to ask about a replaced line of this file.
    pub(crate) fn rules(scope_path: &str) -> Vec<usize> {
        (0..RULES.len())
            .filter(|&i| FLOW_RULES.contains(&RULES[i].id) && RULES[i].scope.applies(scope_path))
            .collect()
    }

    /// The line with each followed variable replaced by its source, and the byte range of the
    /// first one in the line. Then takes in what the line itself assigns or checks.
    pub(crate) fn step(&mut self, line: &str) -> Option<(String, usize, usize)> {
        if line.len() > MAX_LINE {
            return None;
        }
        let p = patterns();
        let code = line.trim_start();
        if code.is_empty() || code.starts_with('#') || code.starts_with("//") {
            return None;
        }
        let indent = line.len() - code.len();
        if p.function.is_match(line) {
            // A new function: what an earlier one at this level assigned is out of reach.
            self.vars.retain(|v| v.indent <= indent);
        }
        if !self.js && self.parameters(line, code, indent) {
            return None;
        }
        let assigned = p.assign.captures(line);
        let from = assigned
            .as_ref()
            .and_then(|c| c.get(3))
            .map_or(0, |m| m.start());
        let used = self.replace(line, from);
        if p.check.is_match(line) {
            // A test against a list or a pattern: taken as the check that makes the value safe.
            self.vars.retain(|v| find(line, &v.name, 0).is_none());
        }
        if let Some(c) = assigned {
            self.assign(&c[1], &c[2] == "+=", &c[3], indent);
        }
        used
    }

    /// Takes in the parameters of a decorated tool; true while the line belongs to its head.
    fn parameters(&mut self, line: &str, code: &str, indent: usize) -> bool {
        let p = patterns();
        if p.decorator.is_match(line) {
            self.tool = Tool::Decorated;
            return true;
        }
        let list = match self.tool {
            Tool::No => return false,
            Tool::Decorated if code.starts_with("def ") || code.starts_with("async def ") => {
                self.tool = Tool::Parameters;
                code.find('(').map_or("", |i| &code[i..])
            }
            Tool::Decorated => return true, // another decorator, or its arguments
            Tool::Parameters => code,
        };
        for c in p.parameter.captures_iter(list) {
            let name = &c[1];
            if c.get(2).is_none() && !matches!(name, "self" | "ctx" | "context") {
                self.remember(name, format!("args.{name}"), indent + 1);
            }
        }
        if list.contains("):") || list.contains(") ->") || self.vars.len() == MAX_VARS {
            self.tool = Tool::No;
        }
        true
    }

    fn remember(&mut self, name: &str, source: String, indent: usize) {
        self.vars.retain(|v| v.name != name);
        if self.vars.len() == MAX_VARS {
            self.vars.remove(0);
        }
        self.vars.push(Var {
            name: name.to_owned(),
            source,
            indent,
        });
    }

    fn replace(&self, line: &str, from: usize) -> Option<(String, usize, usize)> {
        let mut first: Option<(usize, usize)> = None;
        let mut text = line.to_owned();
        // Newest first: a replaced text is not searched for older names, which its own cannot hold.
        for v in self.vars.iter().rev() {
            let Some(at) = find(line, &v.name, from) else {
                continue;
            };
            if first.is_none_or(|(start, _)| at < start) {
                first = Some((at, at + v.name.len()));
            }
            let mut pos = from;
            while let Some(at) = find(&text, &v.name, pos) {
                text.replace_range(at..at + v.name.len(), &v.source);
                pos = at + v.source.len();
            }
        }
        first.map(|(start, end)| (text, start, end))
    }

    fn assign(&mut self, name: &str, append: bool, value: &str, indent: usize) {
        let source = self.source(value);
        match source {
            Some(source) => self.remember(name, source, indent),
            // `if not q: q = ""` is deeper than the first assignment and leaves the other branch.
            None if !append => self.vars.retain(|v| v.name != name || indent > v.indent),
            None => {}
        }
    }

    /// Where `value` comes from, if from outside and through nothing but [`PASSES_ON`] calls.
    fn source(&self, value: &str) -> Option<String> {
        let p = patterns();
        let calls_pass = |before: usize| {
            p.call
                .captures_iter(&value[..before])
                .all(|c| PASSES_ON.contains(&&c[1]))
        };
        if let Some(m) = p.source.find(value).filter(|m| calls_pass(m.start())) {
            return Some(format!("{}.value", m.as_str()));
        }
        if p.model.is_match(value) && calls_pass(value.len()) {
            return Some("response.message.content".to_owned());
        }
        if let Some(c) = p.tool.captures(value) {
            let start = c.get(0).map_or(0, |m| m.start());
            if calls_pass(start) {
                return Some(format!("args.{}", &c[1]));
            }
        }
        self.vars
            .iter()
            .rev()
            .find(|v| find(value, &v.name, 0).is_some_and(calls_pass) && self.really_used(value, v))
            .map(|v| v.source.clone())
    }

    /// Not a word inside a plain string: `"no query given"` does not use `query`.
    fn really_used(&self, value: &str, v: &Var) -> bool {
        let value = value.trim_start();
        let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            return true;
        };
        // Only the part behind the first literal: `"a" + q`, `"%s" % q`, `"{}".format(q)`.
        value[1..].find(quote).is_some_and(|end| {
            find(&value[end + 2..], &v.name, 0).is_some() || (self.js && value.contains("${"))
        })
    }
}

/// The byte offset of `name` in `text` at or after `from`, as a whole name that is not a field,
/// a keyword argument's own name or part of a longer word.
fn find(text: &str, name: &str, from: usize) -> Option<usize> {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let mut pos = from;
    while let Some(i) = text.get(pos..)?.find(name) {
        let (start, end) = (pos + i, pos + i + name.len());
        let before = text[..start].chars().next_back();
        let after = text[end..].trim_start();
        let keyword = after.starts_with('=') && !after.starts_with("==")
            || (after.starts_with(':') && !after.starts_with("::") && before != Some('{'));
        if !before.is_some_and(|c| word(c) || c == '.')
            && !text[end..].starts_with(word)
            && !keyword
        {
            return Some(start);
        }
        pos = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::scan::{Engine, Source};

    fn ids(path: &str, text: &str) -> Vec<(usize, &'static str)> {
        let src = Source {
            path: path.into(),
            text: text.into(),
            added: None,
        };
        let found = Engine::new().scan(&src);
        found.iter().map(|f| (f.line, f.rule_id)).collect()
    }

    #[test]
    fn a_value_is_followed_through_variables() {
        let py = "def f():\n    name = request.args.get(\"n\")\n    path = f\"/data/{name}\"\n    return open(path)\n";
        assert_eq!(ids("a.py", py), [(4, "INJ-010")]);
        let js = "app.get('/', (req, res) => {\n  const url = req.query.url;\n  fetch(url);\n});\n";
        assert_eq!(ids("a.js", js), [(3, "INJ-011")]);
        let tool = "def run(args):\n    cmd = args[\"command\"]\n    subprocess.run(cmd)\n";
        assert!(ids("a.py", tool).contains(&(3, "AGT-005")));
        let model = "def f():\n    sql = resp.choices[0].message.content\n    cur.execute(sql)\n";
        assert_eq!(ids("a.py", model), [(3, "LLM-002")]);
    }

    #[test]
    fn the_parameters_of_a_tool_come_from_the_model() {
        let one =
            "@mcp.tool()\ndef read(file_path: str) -> str:\n    return open(file_path).read()\n";
        assert_eq!(ids("s.py", one), [(3, "AGT-007")]);
        let many = "@tool\nasync def get(\n    url: str,\n    retries: int = 3,\n) -> str:\n    r = httpx.get(url)\n";
        assert_eq!(ids("s.py", many), [(6, "AGT-006")]);
        // The same function without the decorator is called by the program itself.
        let plain = "def read(file_path: str) -> str:\n    return open(file_path).read()\n";
        assert_eq!(ids("s.py", plain), []);
        // The next function is not a tool.
        let next = format!("{one}\ndef load(file_path):\n    return open(file_path)\n");
        assert_eq!(ids("s.py", &next), [(3, "AGT-007")]);
    }

    #[test]
    fn a_check_a_conversion_or_a_new_value_ends_the_trail() {
        for body in [
            "p = int(request.args[\"p\"])\n    open(p)",
            "p = secure_filename(request.args[\"p\"])\n    open(p)",
            "p = request.args[\"p\"]\n    p = \"fixed\"\n    open(p)",
            "p = request.args[\"p\"]\n    if p not in ALLOWED:\n        return\n    open(p)",
            "p = request.args[\"p\"]\n    open(\"/etc/motd\")",
            "p = request.args[\"p\"]\n    open(self.p)",
        ] {
            assert_eq!(
                ids("a.py", &format!("def f():\n    {body}\n")),
                [],
                "{body}"
            );
        }
        // The next function has its own variables.
        let two = "def f():\n    p = request.args[\"p\"]\n\ndef g(p):\n    open(p)\n";
        assert_eq!(ids("a.py", two), []);
        // A default in a branch leaves the other branch.
        let default = "def f():\n    p = request.args.get(\"p\")\n    if not p:\n        p = \"x\"\n    open(p)\n";
        assert_eq!(ids("a.py", default), [(5, "INJ-010")]);
    }

    #[test]
    fn the_finding_shows_the_line_as_written() {
        let src = Source {
            path: "a.py".into(),
            text: "def f():\n    p = request.args[\"p\"]\n    open(p)\n".into(),
            added: Some(vec![(3, 3)]),
        };
        let f = Engine::new().scan(&src);
        assert_eq!(
            (f[0].snippet.as_str(), f[0].line, f[0].column),
            ("open(p)", 3, 10)
        );
        let muted = "def f():\n    p = request.args[\"p\"]\n    open(p)  # dewtrap:ignore INJ-010 reviewed\n";
        assert_eq!(ids("a.py", muted), []);
    }

    #[test]
    fn many_variables_and_long_lines_stay_cheap() {
        let mut text = String::from("def f():\n");
        for i in 0..20_000 {
            text.push_str(&format!("    v{i} = request.args[\"a\"]\n    open(v{i})\n"));
        }
        let start = std::time::Instant::now();
        assert!(!ids("a.py", &text).is_empty());
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }
}
