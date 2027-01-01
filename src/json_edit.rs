//! Writes changes into a user's JSON file without reformatting the rest of it.

use std::collections::HashMap;

use anyhow::Result;
use serde::Serialize;
use serde_json::{ser::PrettyFormatter, Serializer, Value};

/// Where a value sits in the source text. `items` is empty for anything but an object or array.
struct Node {
    start: usize,
    end: usize,
    items: Vec<Item>,
}

struct Item {
    start: usize,
    /// Empty for array elements.
    key: String,
    key_end: usize,
    value: Node,
}

/// The file's own style, read from its outermost object.
struct Style<'a> {
    text: &'a str,
    newline: &'static str,
    unit: &'a str,
    multiline: bool,
    colon: &'a str,
}

/// Returns `text`, which holds `old`, changed to hold `new`. Only the values that differ are
/// touched, and added values follow the indentation and line endings around them.
pub(crate) fn rewrite(text: &str, old: &Value, new: &Value) -> Result<String> {
    let start = skip_space(text, 0);
    let root = scan(text, start);
    let Some(first) = root.items.first() else {
        return Ok(serde_json::to_string_pretty(new)? + "\n");
    };
    let lead = &text[root.start + 1..first.start];
    let style = Style {
        text,
        newline: if lead.contains("\r\n") { "\r\n" } else { "\n" },
        unit: lead.rsplit_once('\n').map_or("", |(_, indent)| indent),
        multiline: lead.contains('\n'),
        colon: if first.key.is_empty() {
            ": "
        } else {
            &text[first.key_end..first.value.start]
        },
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..root.start]);
    style.write(&root, old, new, "", &mut out)?;
    out.push_str(&text[root.end..]);
    // Losing the layout is better than writing wrong settings.
    if serde_json::from_str::<Value>(&out).is_ok_and(|written| written == *new) {
        Ok(out)
    } else {
        Ok(serde_json::to_string_pretty(new)? + "\n")
    }
}

impl Style<'_> {
    fn write(
        &self,
        node: &Node,
        old: &Value,
        new: &Value,
        indent: &str,
        out: &mut String,
    ) -> Result<()> {
        if old == new {
            out.push_str(&self.text[node.start..node.end]);
            return Ok(());
        }
        let items = &node.items;
        // What to write, in order: the source item it comes from, if any, its key and its value.
        let plan: Vec<(Option<usize>, &str, &Value)> = match (old, new) {
            (Value::Object(old), Value::Object(new)) => items
                .iter()
                .enumerate()
                .filter_map(|(i, item)| Some((Some(i), item.key.as_str(), new.get(&item.key)?)))
                .chain(
                    new.iter()
                        .filter(|(key, _)| !old.contains_key(*key))
                        .map(|(key, value)| (None, key.as_str(), value)),
                )
                .collect(),
            (Value::Array(old), Value::Array(new)) => align(old, new)
                .into_iter()
                .zip(new)
                .map(|(source, value)| (source, "", value))
                .collect(),
            _ => {
                out.push_str(&self.fresh(new, indent, self.multiline)?);
                return Ok(());
            }
        };
        let brackets = if new.is_object() { "{}" } else { "[]" };
        if plan.is_empty() {
            out.push_str(brackets);
            return Ok(());
        }

        let between = |left: usize| &self.text[items[left].value.end..items[left + 1].start];
        let inline = if self.colon.ends_with(char::is_whitespace) {
            ", "
        } else {
            ","
        };
        let (lead, trail) = match (items.first(), items.last()) {
            (Some(first), Some(last)) => (
                self.text[node.start + 1..first.start].to_owned(),
                self.text[last.value.end..node.end - 1].to_owned(),
            ),
            _ if self.multiline => (
                format!("{}{indent}{}", self.newline, self.unit),
                format!("{}{indent}", self.newline),
            ),
            _ => Default::default(),
        };
        let separator = match items.len() {
            0 | 1 if lead.contains('\n') => format!(",{lead}"),
            0 | 1 => inline.to_owned(),
            count => between(count - 2).to_owned(),
        };
        let child_indent = lead.rsplit_once('\n').map_or(indent, |(_, indent)| indent);
        // JSON keeps the last of several equal keys, so only that one holds the parsed value.
        let last_use: HashMap<&str, usize> = items
            .iter()
            .enumerate()
            .map(|(i, item)| (item.key.as_str(), i))
            .collect();

        out.push_str(&brackets[..1]);
        out.push_str(&lead);
        for (position, (source, key, value)) in plan.into_iter().enumerate() {
            if position > 0 {
                out.push_str(match source {
                    Some(i) if i > 0 => between(i - 1),
                    _ => &separator,
                });
            }
            let Some(i) = source else {
                if new.is_object() {
                    out.push_str(&serde_json::to_string(key)?);
                    out.push_str(self.colon);
                }
                out.push_str(&self.fresh(value, child_indent, lead.contains('\n'))?);
                continue;
            };
            let item = &items[i];
            out.push_str(&self.text[item.start..item.value.start]);
            if new.is_object() && last_use[key] != i {
                out.push_str(&self.text[item.value.start..item.value.end]);
            } else {
                let previous = if new.is_object() { &old[key] } else { &old[i] };
                self.write(&item.value, previous, value, child_indent, out)?;
            }
        }
        out.push_str(&trail);
        out.push_str(&brackets[1..]);
        Ok(())
    }

    /// A value that is not in the source, on one line or indented like the file.
    fn fresh(&self, value: &Value, indent: &str, multiline: bool) -> Result<String> {
        if !multiline {
            return Ok(value.to_string());
        }
        let mut bytes = Vec::new();
        value.serialize(&mut Serializer::with_formatter(
            &mut bytes,
            PrettyFormatter::with_indent(self.unit.as_bytes()),
        ))?;
        // A JSON string never holds a raw line break, so every one here is formatting.
        Ok(String::from_utf8(bytes)?.replace('\n', &format!("{}{indent}", self.newline)))
    }
}

/// For each new element, the old element it is or was made from.
fn align(old: &[Value], new: &[Value]) -> Vec<Option<usize>> {
    let mut from = 0;
    let mut sources: Vec<Option<usize>> = new
        .iter()
        .map(|value| {
            let found = old[from..].iter().position(|other| other == value)? + from;
            from = found + 1;
            Some(found)
        })
        .collect();
    let mut low = 0;
    for index in 0..new.len() {
        if sources[index].is_none() {
            let high = sources[index..]
                .iter()
                .flatten()
                .next()
                .copied()
                .unwrap_or(old.len());
            sources[index] = (low..high).find(|&i| similar(&old[i], &new[index]));
        }
        low = sources[index].map_or(low, |i| i + 1);
    }
    sources
}

fn similar(a: &Value, b: &Value) -> bool {
    a == b
        || match (a, b) {
            (Value::Object(a), Value::Object(b)) => a
                .iter()
                .any(|(key, value)| b.get(key).is_some_and(|other| similar(value, other))),
            (Value::Array(a), Value::Array(b)) => a.iter().any(|x| b.iter().any(|y| similar(x, y))),
            _ => false,
        }
}

fn skip_space(text: &str, from: usize) -> usize {
    let rest = &text[from..];
    from + rest.len() - rest.trim_start_matches([' ', '\t', '\r', '\n']).len()
}

fn string_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut at = start + 1;
    while bytes[at] != b'"' {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    at + 1
}

/// Finds the parts of the value at `start`. The caller has already parsed `text` as JSON, so
/// this does not check the syntax again, and serde_json has limited how deep it nests.
fn scan(text: &str, start: usize) -> Node {
    let bytes = text.as_bytes();
    let mut items = Vec::new();
    let end = match bytes[start] {
        b'"' => string_end(text, start),
        open @ (b'{' | b'[') => {
            let mut at = skip_space(text, start + 1);
            while !matches!(bytes[at], b'}' | b']') {
                if bytes[at] == b',' {
                    at = skip_space(text, at + 1);
                }
                let (key, key_end, value_start) = if open == b'{' {
                    let end = string_end(text, at);
                    let key = serde_json::from_str(&text[at..end]).unwrap_or_default();
                    let colon = skip_space(text, end);
                    (key, end, skip_space(text, colon + 1))
                } else {
                    (String::new(), at, at)
                };
                let value = scan(text, value_start);
                let next = skip_space(text, value.end);
                items.push(Item {
                    start: at,
                    key,
                    key_end,
                    value,
                });
                at = next;
            }
            at + 1
        }
        _ => text[start..]
            .find([',', ']', '}', ' ', '\t', '\r', '\n'])
            .map_or(text.len(), |length| start + length),
    };
    Node { start, end, items }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn edit(text: &str, change: impl FnOnce(&mut Value)) -> String {
        let old: Value = serde_json::from_str(text).unwrap();
        let mut new = old.clone();
        change(&mut new);
        rewrite(text, &old, &new).unwrap()
    }

    fn remove(text: &str, key: &str) -> String {
        edit(text, |value| {
            value.as_object_mut().unwrap().remove(key);
        })
    }

    #[test]
    fn a_removed_member_takes_only_its_own_comma_and_line() {
        let text = "{\n  \"a\": 1,\n\n  \"b\": [1,  2],\n  \"c\": 1e3\n}";
        assert_eq!(remove(text, "a"), "{\n  \"b\": [1,  2],\n  \"c\": 1e3\n}");
        assert_eq!(remove(text, "b"), "{\n  \"a\": 1,\n  \"c\": 1e3\n}");
        assert_eq!(remove(text, "c"), "{\n  \"a\": 1,\n\n  \"b\": [1,  2]\n}");
        assert_eq!(remove("{ \"a\": 1 }\n", "a"), "{}\n");
    }

    #[test]
    fn added_values_follow_the_style_around_them() {
        let add = |text: &str| edit(text, |value| value["new"] = json!({"k": [1]}));
        assert_eq!(
            add("{\n\t\"a\": 1\n}\n"),
            "{\n\t\"a\": 1,\n\t\"new\": {\n\t\t\"k\": [\n\t\t\t1\n\t\t]\n\t}\n}\n"
        );
        assert_eq!(
            add("{\r\n  \"a\": 1\r\n}"),
            "{\r\n  \"a\": 1,\r\n  \"new\": {\r\n    \"k\": [\r\n      1\r\n    ]\r\n  }\r\n}"
        );
        assert_eq!(add("{\"a\":1}"), "{\"a\":1,\"new\":{\"k\":[1]}}");
        assert_eq!(add("{ \"a\": 1 }"), "{ \"a\": 1, \"new\": {\"k\":[1]} }");
        // An empty section has no style of its own.
        assert_eq!(
            edit("{\n  \"a\": {}\n}", |value| value["a"]["b"] = json!(1)),
            "{\n  \"a\": {\n    \"b\": 1\n  }\n}"
        );
        assert_eq!(
            edit("{}", |value| value["a"] = json!(1)),
            "{\n  \"a\": 1\n}\n"
        );
    }

    #[test]
    fn array_edits_keep_the_untouched_elements() {
        let text = "{\"list\": [{\"m\": \"x\", \"h\": [1,  2]}, {\"m\": \"y\",  \"h\": [3]}, 7]}";
        assert_eq!(
            edit(text, |value| value["list"] =
                json!([{"m": "x", "h": [2]}, 7, 8])),
            "{\"list\": [{\"m\": \"x\", \"h\": [2]}, 7, 8]}"
        );
        assert_eq!(
            edit("[[{ }]]", |value| *value = json!([[{}, 1]])),
            "[[{ }, 1]]"
        );
        assert_eq!(
            edit("[1, 2]", |value| *value = json!([0, 1, 2])),
            "[0, 1, 2]"
        );
    }

    #[test]
    fn tricky_text_is_read_as_json_reads_it() {
        let text = "{\"q\\\"},\": \"[{,\\\\\", \"d\": 1, \"d\": {\"x\": 1,  \"y\": 2}, \"é\": \"\\u00e9\"}";
        assert_eq!(
            edit(text, |value| value["d"] = json!({"y": 2})),
            "{\"q\\\"},\": \"[{,\\\\\", \"d\": 1, \"d\": {\"y\": 2}, \"é\": \"\\u00e9\"}"
        );
        assert_eq!(
            remove(text, "d"),
            "{\"q\\\"},\": \"[{,\\\\\", \"é\": \"\\u00e9\"}"
        );
    }
}
