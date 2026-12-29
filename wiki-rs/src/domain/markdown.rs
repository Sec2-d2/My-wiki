#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};

use ammonia::Builder;
use once_cell::sync::Lazy;
use pulldown_cmark::{html, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde::Serialize;
use utoipa::ToSchema;

static WIKI_LINK_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\[\[([a-z0-9][a-z0-9/_-]{0,179})(?:\|([^\]]{1,120}))?\]\]")
        .unwrap_or_else(|_| unreachable!("static wiki-link regex must compile"))
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct TocItem {
    pub level: u8,
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RenderedMarkdown {
    pub html: String,
    pub toc: Vec<TocItem>,
    pub wiki_links: Vec<String>,
}

/// Converts untrusted Markdown to strictly sanitized HTML using `pulldown-cmark` + `ammonia`.
/// Also extracts heading TOC anchors and normalized `[[wiki-links]]`.
pub fn render_safe_markdown(source: &str) -> RenderedMarkdown {
    let wiki_links = extract_wiki_links(source);
    let preprocessed = rewrite_wiki_links_to_md(source);

    let mut options = Options::empty();
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TASKLISTS);
    options.insert(Options::ENABLE_HEADING_ATTRIBUTES);

    let parser = Parser::new_ext(&preprocessed, options);
    let mut toc = Vec::new();
    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    let mut in_heading: Option<HeadingLevel> = None;
    let mut heading_buf = String::new();
    let mut events = Vec::new();

    for event in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                in_heading = Some(level);
                heading_buf.clear();
            }
            Event::End(TagEnd::Heading(level)) => {
                if in_heading.take().is_some() {
                    let base = heading_anchor(&heading_buf);
                    let count = slug_counts.entry(base.clone()).or_insert(0);
                    *count += 1;
                    let anchor = if *count == 1 {
                        base
                    } else {
                        format!("{base}-{count}")
                    };
                    let level_num = heading_level_num(level);
                    toc.push(TocItem {
                        level: level_num,
                        id: anchor.clone(),
                        text: heading_buf.trim().to_owned(),
                    });
                    events.push(Event::Html(
                        format!(
                            "<h{level_num} id=\"{anchor}\">{}<a class=\"heading-anchor\" href=\"#{anchor}\" aria-label=\"Link to section\">#</a></h{level_num}>",
                            escape_html(&heading_buf)
                        )
                        .into(),
                    ));
                }
            }
            Event::Text(ref t) if in_heading.is_some() => {
                heading_buf.push_str(t);
            }
            Event::Code(ref c) if in_heading.is_some() => {
                heading_buf.push_str(c);
            }
            other => {
                if in_heading.is_none() {
                    events.push(other);
                }
            }
        }
    }

    let mut raw_html = String::with_capacity(source.len().saturating_mul(2));
    html::push_html(&mut raw_html, events.into_iter());

    let clean_html = sanitize_html(&raw_html);

    RenderedMarkdown {
        html: clean_html,
        toc,
        wiki_links,
    }
}

pub fn extract_wiki_links(source: &str) -> Vec<String> {
    let mut links = BTreeSet::new();
    for cap in WIKI_LINK_RE.captures_iter(source) {
        if let Some(m) = cap.get(1) {
            let slug = m.as_str().trim().to_ascii_lowercase();
            if !slug.contains("..") && slug.len() <= 180 {
                links.insert(slug);
            }
        }
    }
    links.into_iter().collect()
}

fn rewrite_wiki_links_to_md(source: &str) -> String {
    WIKI_LINK_RE
        .replace_all(source, |caps: &regex::Captures<'_>| {
            let slug = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let label = caps.get(2).map(|m| m.as_str()).unwrap_or(slug);
            format!("[{label}](/pages/{slug})")
        })
        .into_owned()
}

fn sanitize_html(raw: &str) -> String {
    let mut builder = Builder::default();
    builder
        .add_generic_attributes(["id", "class", "aria-label"])
        .url_schemes(["http", "https", "mailto"].into_iter().collect())
        .link_rel(Some("noopener noreferrer nofollow"))
        .add_tags(["h1", "h2", "h3", "h4", "h5", "h6", "table", "thead", "tbody", "tr", "th", "td", "pre", "code", "input"])
        .add_tag_attributes("code", ["class"])
        .add_tag_attributes("input", ["type", "checked", "disabled"]);
    builder.clean(raw).to_string()
}

fn heading_anchor(text: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in text.chars().flat_map(|c| c.to_lowercase()) {
        if ch.is_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "section".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xss_payloads_are_neutralized() {
        let md = "# Title\n\n<script>alert(1)</script>\n\n[evil](javascript:alert(2))\n\n<img src=x onerror=alert(3)>";
        let rendered = render_safe_markdown(md);
        assert!(!rendered.html.contains("<script"));
        assert!(!rendered.html.contains("onerror"));
        assert!(!rendered.html.contains("javascript:"));
    }

    #[test]
    fn extracts_wiki_links_and_toc() {
        let md = "## Architecture\nSee [[storage-boundaries|Storage]] and [[security/auth]].";
        let rendered = render_safe_markdown(md);
        assert_eq!(rendered.toc.len(), 1);
        assert_eq!(rendered.toc[0].id, "architecture");
        assert_eq!(
            rendered.wiki_links,
            vec!["security/auth".to_owned(), "storage-boundaries".to_owned()]
        );
    }
}
