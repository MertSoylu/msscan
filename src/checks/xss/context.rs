//! Where in an HTML document a reflected value landed.

/// The parsing context of a reflection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Context {
    /// Between tags: `<p>HERE</p>`.
    HtmlText,
    /// Inside a quoted attribute value. `quote` is `"` or `'`.
    AttrQuoted {
        attr: String,
        quote: char,
        at_start: bool,
    },
    /// Inside an unquoted attribute value.
    AttrUnquoted { attr: String, at_start: bool },
    /// Inside a tag but not in a value: `<div HERE>` or `<HERE>`.
    TagInner,
    /// Inside a JavaScript string literal in a `<script>` block.
    ScriptString { quote: char },
    /// Inside `<script>` but outside any string.
    ScriptCode,
    /// Inside `<!-- ... -->`.
    Comment,
    /// Inside a raw-text element (`textarea`, `title`, `style`, ...).
    RawText { tag: String },
}

impl Context {
    pub fn describe(&self) -> String {
        match self {
            Context::HtmlText => "HTML text".into(),
            Context::AttrQuoted { attr, quote, .. } => format!("{quote}-quoted `{attr}` attribute"),
            Context::AttrUnquoted { attr, .. } => format!("unquoted `{attr}` attribute"),
            Context::TagInner => "inside a tag".into(),
            Context::ScriptString { quote } => format!("{quote}-quoted JavaScript string"),
            Context::ScriptCode => "JavaScript code".into(),
            Context::Comment => "HTML comment".into(),
            Context::RawText { tag } => format!("<{tag}> raw text"),
        }
    }

    /// Attributes whose value is a URL that can carry `javascript:`.
    pub fn is_url_attr(&self) -> bool {
        match self {
            Context::AttrQuoted { attr, at_start, .. }
            | Context::AttrUnquoted { attr, at_start } => {
                *at_start
                    && matches!(
                        attr.as_str(),
                        "href" | "src" | "action" | "formaction" | "data" | "xlink:href"
                    )
            }
            _ => false,
        }
    }
}

const RAW_TEXT: &[&str] = &[
    "textarea", "title", "style", "xmp", "noscript", "noembed", "iframe",
];

/// Last case-insensitive (ASCII) occurrence of `needle` in `hay[..end]`.
fn rfind_ci(lower: &str, needle: &str, end: usize) -> Option<usize> {
    lower[..end].rfind(needle)
}

/// Every context in which `marker` appears in `body`.
pub fn find_contexts(body: &str, marker: &str) -> Vec<Context> {
    let lower = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(rel) = body[start..].find(marker) {
        let pos = start + rel;
        let ctx = context_at(body, &lower, pos);
        if !out.contains(&ctx) {
            out.push(ctx);
        }
        start = pos + marker.len();
    }
    out
}

/// The context at byte offset `pos` of `body`.
pub fn context_of(body: &str, pos: usize) -> Context {
    context_at(body, &body.to_ascii_lowercase(), pos)
}

fn context_at(body: &str, lower: &str, pos: usize) -> Context {
    // Raw text elements and <script> win over everything else.
    if let Some(open) = rfind_ci(lower, "<script", pos) {
        let closed = rfind_ci(lower, "</script", pos).is_some_and(|c| c > open);
        if !closed && let Some(gt) = lower[open..pos].find('>') {
            return script_context(&body[open + gt + 1..pos]);
        }
    }
    for tag in RAW_TEXT {
        if let Some(open) = rfind_ci(lower, &format!("<{tag}"), pos) {
            // Make sure it is the tag itself and not e.g. <titlebar>.
            let after = lower
                .as_bytes()
                .get(open + 1 + tag.len())
                .copied()
                .unwrap_or(b' ');
            if !(after == b'>' || after.is_ascii_whitespace() || after == b'/') {
                continue;
            }
            let closed = rfind_ci(lower, &format!("</{tag}"), pos).is_some_and(|c| c > open);
            if !closed && lower[open..pos].contains('>') {
                return Context::RawText {
                    tag: (*tag).to_string(),
                };
            }
        }
    }
    if let Some(open) = rfind_ci(lower, "<!--", pos) {
        let closed = rfind_ci(lower, "-->", pos).is_some_and(|c| c > open);
        if !closed {
            return Context::Comment;
        }
    }
    let last_lt = lower[..pos].rfind('<');
    let last_gt = lower[..pos].rfind('>');
    if let Some(lt) = last_lt {
        let is_tag = lower[lt + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
        if is_tag && last_gt.is_none_or(|gt| gt < lt) {
            return tag_context(&body[lt..pos]);
        }
    }
    Context::HtmlText
}

/// `prefix` is the tag text from `<` up to the reflection.
fn tag_context(prefix: &str) -> Context {
    #[derive(PartialEq)]
    enum S {
        TagName,
        BeforeAttr,
        AttrName,
        AfterName,
        BeforeValue,
        Quoted(char),
        Unquoted,
    }
    let mut s = S::TagName;
    let mut attr = String::new();
    let mut value_len = 0usize;
    for c in prefix.chars().skip(1) {
        s = match s {
            S::TagName if c.is_whitespace() || c == '/' => S::BeforeAttr,
            S::TagName => S::TagName,
            S::BeforeAttr if c.is_whitespace() || c == '/' => S::BeforeAttr,
            S::BeforeAttr => {
                attr.clear();
                attr.push(c.to_ascii_lowercase());
                S::AttrName
            }
            S::AttrName if c == '=' => S::BeforeValue,
            S::AttrName if c.is_whitespace() => S::AfterName,
            S::AttrName => {
                attr.push(c.to_ascii_lowercase());
                S::AttrName
            }
            S::AfterName if c == '=' => S::BeforeValue,
            S::AfterName if c.is_whitespace() => S::AfterName,
            S::AfterName => {
                attr.clear();
                attr.push(c.to_ascii_lowercase());
                S::AttrName
            }
            S::BeforeValue if c.is_whitespace() => S::BeforeValue,
            S::BeforeValue if c == '"' || c == '\'' => {
                value_len = 0;
                S::Quoted(c)
            }
            S::BeforeValue => {
                value_len = 1;
                S::Unquoted
            }
            S::Quoted(q) if c == q => S::BeforeAttr,
            S::Quoted(q) => {
                value_len += 1;
                S::Quoted(q)
            }
            S::Unquoted if c.is_whitespace() => S::BeforeAttr,
            S::Unquoted => {
                value_len += 1;
                S::Unquoted
            }
        };
    }
    match s {
        S::Quoted(q) => Context::AttrQuoted {
            attr,
            quote: q,
            at_start: value_len == 0,
        },
        S::Unquoted => Context::AttrUnquoted {
            attr,
            at_start: value_len == 0,
        },
        S::BeforeValue => Context::AttrUnquoted {
            attr,
            at_start: true,
        },
        _ => Context::TagInner,
    }
}

/// `code` is the script body from after `<script ...>` up to the reflection.
fn script_context(code: &str) -> Context {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut line_comment = false;
    let mut block_comment = false;
    let mut prev = '\0';
    for c in code.chars() {
        if line_comment {
            if c == '\n' {
                line_comment = false;
            }
        } else if block_comment {
            if prev == '*' && c == '/' {
                block_comment = false;
                prev = '\0';
                continue;
            }
        } else if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q || (c == '\n' && q != '`') {
                quote = None;
            }
        } else if c == '"' || c == '\'' || c == '`' {
            quote = Some(c);
        } else if prev == '/' && c == '/' {
            line_comment = true;
        } else if prev == '/' && c == '*' {
            block_comment = true;
        }
        prev = c;
    }
    match quote {
        Some(q) => Context::ScriptString { quote: q },
        None => Context::ScriptCode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "msx123abc";

    fn ctx(html: &str) -> Vec<Context> {
        find_contexts(&html.replace("@", M), M)
    }

    #[test]
    fn text_and_attributes() {
        assert_eq!(ctx("<p>Hello @</p>"), vec![Context::HtmlText]);
        assert_eq!(
            ctx(r#"<input type="text" value="@">"#),
            vec![Context::AttrQuoted {
                attr: "value".into(),
                quote: '"',
                at_start: true
            }]
        );
        assert_eq!(
            ctx("<input value='x@'>"),
            vec![Context::AttrQuoted {
                attr: "value".into(),
                quote: '\'',
                at_start: false
            }]
        );
        assert_eq!(
            ctx("<input value=@ id=x>"),
            vec![Context::AttrUnquoted {
                attr: "value".into(),
                at_start: true
            }]
        );
        assert_eq!(ctx("<div @>"), vec![Context::TagInner]);
        let href = ctx(r#"<a href="@">x</a>"#);
        assert!(href[0].is_url_attr());
        assert!(!ctx(r#"<a title="@">x</a>"#)[0].is_url_attr());
    }

    #[test]
    fn scripts() {
        assert_eq!(
            ctx("<script>var a = '@';</script>"),
            vec![Context::ScriptString { quote: '\'' }]
        );
        assert_eq!(
            ctx("<script>var a = \"x\\\"@\";</script>"),
            vec![Context::ScriptString { quote: '"' }]
        );
        assert_eq!(
            ctx("<script type=\"text/javascript\">var a = @;</script>"),
            vec![Context::ScriptCode]
        );
        assert_eq!(
            ctx("<script>// it's\nvar a = @;</script>"),
            vec![Context::ScriptCode]
        );
        assert_eq!(
            ctx("<script>var t = `a ${b} @`;</script>"),
            vec![Context::ScriptString { quote: '`' }]
        );
        // After the script closed we are back in text.
        assert_eq!(
            ctx("<script>var a=1;</script><p>@</p>"),
            vec![Context::HtmlText]
        );
    }

    #[test]
    fn raw_text_and_comments() {
        assert_eq!(
            ctx("<textarea>@</textarea>"),
            vec![Context::RawText {
                tag: "textarea".into()
            }]
        );
        assert_eq!(
            ctx("<title>Search @</title>"),
            vec![Context::RawText {
                tag: "title".into()
            }]
        );
        assert_eq!(ctx("<titlebar>@</titlebar>"), vec![Context::HtmlText]);
        assert_eq!(ctx("<!-- debug: @ -->"), vec![Context::Comment]);
        assert_eq!(ctx("<!-- x --><b>@</b>"), vec![Context::HtmlText]);
    }

    #[test]
    fn multiple_reflections() {
        let c = ctx("<title>@</title><p>@</p><input value=\"@\">");
        assert_eq!(c.len(), 3);
    }
}
