use serde::Deserialize;
use tracing::trace;

#[derive(Debug, Default, Deserialize)]
struct Frontmatter {
    #[serde(default)]
    tags: Tags,
    description: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum Tags {
    #[default]
    None,
    Single(String),
    Multiple(Vec<String>),
}

impl Tags {
    fn contains(&self, tag: &str) -> bool {
        match self {
            Tags::None => false,
            Tags::Single(t) => t == tag,
            Tags::Multiple(v) => v.iter().any(|t| t == tag),
        }
    }
}

fn parse_frontmatter(content: &str) -> Option<Frontmatter> {
    let raw = extract_frontmatter(content)?;
    match serde_yaml::from_str(raw) {
        Ok(fm) => Some(fm),
        Err(e) => {
            trace!(error = %e, yaml = %raw, "Failed to parse frontmatter YAML");
            None
        }
    }
}

/// Check if markdown content has a specific tag in YAML frontmatter
pub fn has_tag(content: &str, tag: &str) -> bool {
    let Some(frontmatter) = extract_frontmatter(content) else {
        return false;
    };

    trace!(frontmatter = %frontmatter, tag = %tag, "Checking frontmatter for tag");

    parse_frontmatter(content)
        .map(|fm| fm.tags.contains(tag))
        .unwrap_or(false)
}

/// Extract the description field from YAML frontmatter
pub fn get_description(content: &str) -> Option<String> {
    parse_frontmatter(content)?.description
}

/// Check if content has complete frontmatter (both opening and closing ---)
pub fn has_complete_frontmatter(content: &str) -> bool {
    extract_frontmatter(content).is_some()
}

/// Extract YAML frontmatter from markdown content
fn extract_frontmatter(content: &str) -> Option<&str> {
    let content = content.trim_start();
    if !content.starts_with("---") {
        return None;
    }

    let after_start = &content[3..];
    // Skip the newline after opening ---
    let after_start = after_start.trim_start_matches(['\r', '\n']);

    // Find closing ---
    let end_pos = after_start.find("\n---")?;
    Some(&after_start[..end_pos])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inline_array_tags() {
        let content = r#"---
tags: [foo, bar, ai-visible]
---
# Hello"#;
        assert!(has_tag(content, "ai-visible"));
        assert!(has_tag(content, "foo"));
        assert!(!has_tag(content, "baz"));
    }

    #[test]
    fn test_list_format_tags() {
        let content = r#"---
tags:
  - foo
  - ai-visible
  - bar
---
# Hello"#;
        assert!(has_tag(content, "ai-visible"));
        assert!(has_tag(content, "foo"));
        assert!(!has_tag(content, "baz"));
    }

    #[test]
    fn test_single_tag() {
        let content = r#"---
tags: ai-visible
---
# Hello"#;
        assert!(has_tag(content, "ai-visible"));
        assert!(!has_tag(content, "foo"));
    }

    #[test]
    fn test_no_frontmatter() {
        let content = "# Hello\nNo frontmatter here";
        assert!(!has_tag(content, "ai-visible"));
    }

    #[test]
    fn test_quoted_tags() {
        let content = r#"---
tags: ["ai-visible", 'foo']
---
# Hello"#;
        assert!(has_tag(content, "ai-visible"));
        assert!(has_tag(content, "foo"));
    }

    #[test]
    fn test_get_description() {
        let content = r#"---
tags: [foo]
description: This is a test note about something
---
# Hello"#;
        assert_eq!(
            get_description(content),
            Some("This is a test note about something".to_string())
        );
    }

    #[test]
    fn test_get_description_missing() {
        let content = r#"---
tags: [foo]
---
# Hello"#;
        assert_eq!(get_description(content), None);
    }

    #[test]
    fn test_get_description_no_frontmatter() {
        let content = "# Hello\nNo frontmatter here";
        assert_eq!(get_description(content), None);
    }

    #[test]
    fn test_get_description_multiline() {
        let content = r#"---
description: |
  This is a multiline
  description field
tags: [test]
---
# Hello"#;
        let desc = get_description(content);
        assert!(desc.is_some());
        assert!(desc.unwrap().contains("multiline"));
    }

    #[test]
    fn test_list_tags_with_quoted_description() {
        let content = r#"---
tags:
  - ai-visible
description: "Project plan: Egenbyggt bokföringssystem för mitt AB."
---
## Mål"#;
        assert!(has_tag(content, "ai-visible"));
        assert_eq!(
            get_description(content),
            Some("Project plan: Egenbyggt bokföringssystem för mitt AB.".to_string())
        );
    }

    #[test]
    fn test_has_complete_frontmatter() {
        // Complete frontmatter
        let complete = r#"---
tags: [foo]
---
# Hello"#;
        assert!(has_complete_frontmatter(complete));

        // Incomplete - only opening ---
        let incomplete = "---\ntags:";
        assert!(!has_complete_frontmatter(incomplete));

        // Just opening delimiter
        let just_start = "---";
        assert!(!has_complete_frontmatter(just_start));

        // No frontmatter at all
        let no_fm = "# Hello\nNo frontmatter here";
        assert!(!has_complete_frontmatter(no_fm));
    }
}
