// Explicit slim vs offline-embedded OrcaSlicer build flavor selection.
// Shared between `build.rs` and `src/tools/install.rs` (just like `asset.rs`).

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmbedRequest<'a> {
    Slim,
    Vendored,
    ExplicitPath(&'a str),
}

/// Resolve `HIRAM_ORCA_EMBED_IMAGE` explicitly.
/// A cached installer image in `workers/orca/vendor/` MUST NEVER silently alter the
/// selected build flavor when `HIRAM_ORCA_EMBED_IMAGE` is unset or slim.
pub fn resolve_embed_request(
    raw: Option<&str>,
) -> std::result::Result<EmbedRequest<'_>, &'static str> {
    let Some(val) = raw else {
        return Ok(EmbedRequest::Slim);
    };
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("slim")
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
    {
        return Ok(EmbedRequest::Slim);
    }
    if trimmed.eq_ignore_ascii_case("vendored") {
        return Ok(EmbedRequest::Vendored);
    }
    if trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed == "1"
    {
        return Err(
            "ambiguous HIRAM_ORCA_EMBED_IMAGE value; use 'none'/'slim', 'vendored', or an explicit image path",
        );
    }
    Ok(EmbedRequest::ExplicitPath(trimmed))
}
