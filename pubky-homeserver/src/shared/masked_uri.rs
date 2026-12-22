//! Request URLs for the logs, without secrets or personal data.

use axum::extract::{MatchedPath, Request};

/// Query parameters that only say how to page, sort or stream. The others can
/// hold a signup token, a user key or a file path. `state`, a filter in the admin
/// API, is not listed because a website hosted on the homeserver can receive the
/// state of a login in it.
const HARMLESS: [&str; 6] = ["limit", "live", "reverse", "shallow", "sort_by", "wait"];

/// The URL of a request as the logs show it: the matched route instead of the
/// path, and `***` instead of every query value that is not [`HARMLESS`], as in
/// `/signup?signup_token=***`.
pub(crate) fn masked_uri(request: &Request) -> String {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    match request.uri().query() {
        Some(query) => format!("{route}?{}", mask_query(query)),
        None => route.to_owned(),
    }
}

fn mask_query(query: &str) -> String {
    query
        .split('&')
        .map(|parameter| match parameter.split_once('=') {
            Some((name, _)) if !HARMLESS.contains(&name) => format!("{name}=***"),
            _ => parameter.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::mask_query;

    #[test]
    fn shows_only_harmless_values() {
        let harmless = "limit=100&live=true&reverse=false&shallow&sort_by=created_at&wait=25";
        assert_eq!(mask_query(harmless), harmless);
        assert_eq!(
            mask_query("after=1&cursor=2&path=3&pubky-host=4&signup_token=5&state=6&user=7&user=8"),
            "after=***&cursor=***&path=***&pubky-host=***&signup_token=***&state=***&user=***&user=***"
        );
    }
}
