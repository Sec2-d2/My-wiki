#![forbid(unsafe_code)]

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::AppError;

static SLUG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)*$")
        .unwrap_or_else(|_| unreachable!("static slug regex must compile"))
});

static USERNAME_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9._-]{2,31}$")
        .unwrap_or_else(|_| unreachable!("static username regex must compile"))
});

static TAG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9-]{0,39}$")
        .unwrap_or_else(|_| unreachable!("static tag regex must compile"))
});

static SECTION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-z0-9-]{1,48}$")
        .unwrap_or_else(|_| unreachable!("static section regex must compile"))
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct PageId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct UserId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct Version(pub i32);

impl Version {
    pub fn parse(raw: i32) -> Result<Self, AppError> {
        if raw < 1 {
            return Err(AppError::Validation("version must be >= 1".to_owned()));
        }
        Ok(Self(raw))
    }
}

/// Validated hierarchical slug (`^[a-z0-9]+(-[a-z0-9]+)*(/[a-z0-9]+(-[a-z0-9]+)*)*$`).
/// Safe to embed in URL paths and `wiki:v1:page:<slug>` Redis keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct Slug(String);

impl Slug {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let candidate = raw.trim().to_ascii_lowercase();
        if candidate.is_empty() || candidate.len() > 180 || candidate.contains("..") {
            return Err(AppError::Validation(
                "slug must be 1..=180 chars without '..'".to_owned(),
            ));
        }
        if !SLUG_RE.is_match(&candidate) {
            return Err(AppError::Validation(
                "slug may only contain lowercase latin letters, digits, hyphens, and '/'".to_owned(),
            ));
        }
        Ok(Self(candidate))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct Username(String);

impl Username {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let candidate = raw.trim().to_ascii_lowercase();
        if !USERNAME_RE.is_match(&candidate) {
            return Err(AppError::Validation(
                "username must be 3..=32 chars [a-z0-9._-]".to_owned(),
            ));
        }
        Ok(Self(candidate))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct TagName(String);

impl TagName {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let candidate = raw.trim().to_ascii_lowercase();
        if !TAG_RE.is_match(&candidate) {
            return Err(AppError::Validation(
                "tag must be 1..=40 chars [a-z0-9-]".to_owned(),
            ));
        }
        Ok(Self(candidate))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct SectionName(String);

impl SectionName {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let candidate = raw.trim().to_ascii_lowercase();
        if !SECTION_RE.is_match(&candidate) {
            return Err(AppError::Validation(
                "section must be 1..=48 chars [a-z0-9-]".to_owned(),
            ));
        }
        Ok(Self(candidate))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Reader = 1,
    Editor = 2,
    Admin = 3,
}

impl Role {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reader" => Ok(Self::Reader),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            _ => Err(AppError::Validation(
                "role must be reader, editor, or admin".to_owned(),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }

    pub fn can_read(self) -> bool {
        true
    }

    pub fn can_edit(self) -> bool {
        matches!(self, Self::Editor | Self::Admin)
    }

    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rejects_traversal_and_injection() {
        assert!(Slug::parse("security/auth-flow").is_ok());
        assert!(Slug::parse("../etc/passwd").is_err());
        assert!(Slug::parse("wiki:v1:session:123").is_err());
        assert!(Slug::parse("a b").is_err());
        assert!(Slug::parse("").is_err());
    }

    #[test]
    fn role_hierarchy_is_strict() {
        assert!(!Role::Reader.can_edit());
        assert!(Role::Editor.can_edit());
        assert!(!Role::Editor.is_admin());
        assert!(Role::Admin.is_admin());
    }
}
