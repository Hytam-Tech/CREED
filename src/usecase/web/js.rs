//! Same-origin `<script src>` extraction. A deliberately small scanner: it
//! looks for the `src` attribute inside `<script ...>` tags rather than pulling
//! a full HTML parser, because the pages Creed scans are the ones that ship
//! plain `<script>` tags.

const MAX_SCRIPTS: usize = 20;
const MAX_LINKS: usize = 200;

use crate::domain::web::checks::InjectionPoint;

pub fn link_urls(html: &str, base_url: &str) -> Vec<String> {
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };

    let mut urls = Vec::new();
    let mut rest = html;
    while let Some(index) = rest.find('<') {
        rest = &rest[index + 1..];
        let tag_end = match rest.find('>') {
            Some(close) => close,
            None => break,
        };
        let tag = &rest[..tag_end];
        let lower = tag.to_ascii_lowercase();
        let token = lower
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let is_anchor = token == "a";
        let is_area = token == "area";
        if (is_anchor || is_area)
            && let Some(href) = attribute(tag, "href")
        {
            push_link(&mut urls, &href, base_url, &origin);
        }
        rest = &rest[tag_end + 1..];
        if urls.len() >= MAX_LINKS {
            break;
        }
    }
    urls
}

fn push_link(urls: &mut Vec<String>, href: &str, base_url: &str, origin: &str) {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return;
    }
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
    {
        return;
    }
    let without_fragment = href.split('#').next().unwrap_or(href);
    let Some(mut absolute) = resolve(without_fragment, base_url, origin) else {
        return;
    };
    if let Some(stripped) = absolute.strip_suffix('/')
        && stripped.len() > origin.len()
    {
        absolute = stripped.to_string();
    }
    if !urls.contains(&absolute) {
        urls.push(absolute);
    }
}

pub fn injection_points(html: &str, base_url: &str) -> Vec<InjectionPoint> {
    const MAX_POINTS: usize = 48;
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };
    let mut points: Vec<InjectionPoint> = Vec::new();

    let mut rest = html;
    while let Some(start) = rest.find("<form") {
        let after = &rest[start..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let tag = &after[..open_end];
        let body = &after[open_end + 1..];
        let close = body.find("</form>").unwrap_or(body.len());
        let inner = &body[..close];
        let method = attribute(tag, "method").unwrap_or_else(|| "get".to_string());
        let action = attribute(tag, "action").unwrap_or_default();
        let target = if action.trim().is_empty() {
            base_url.to_string()
        } else {
            resolve(action.trim(), base_url, &origin).unwrap_or_else(|| base_url.to_string())
        };
        let names = input_names(inner);

        if method.eq_ignore_ascii_case("post") {
            for name in &names {
                let body = names
                    .iter()
                    .map(|field| {
                        if field == name {
                            format!(
                                "{field}={}",
                                crate::domain::web::checks::INJECTION_PLACEHOLDER
                            )
                        } else {
                            format!("{field}=")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                push_point(
                    &mut points,
                    InjectionPoint {
                        url: target.clone(),
                        param: name.clone(),
                        method: crate::domain::web::ports::HttpMethod::Post,
                        body: Some(body),
                    },
                );
            }
        } else if method.eq_ignore_ascii_case("get") {
            for name in names {
                push_point(
                    &mut points,
                    InjectionPoint {
                        url: query_with(&target, &name),
                        param: name,
                        method: crate::domain::web::ports::HttpMethod::Get,
                        body: None,
                    },
                );
            }
        }
        rest = &body[close..];
        if points.len() >= MAX_POINTS {
            return points;
        }
    }

    for link in link_urls(html, base_url) {
        let Some((path, query)) = link.split_once('?') else {
            continue;
        };
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("").trim();
            if !name.is_empty() {
                push_point(
                    &mut points,
                    InjectionPoint {
                        url: query_with(path, name),
                        param: name.to_string(),
                        method: crate::domain::web::ports::HttpMethod::Get,
                        body: None,
                    },
                );
            }
            if points.len() >= MAX_POINTS {
                return points;
            }
        }
    }
    points
}

fn query_with(target: &str, name: &str) -> String {
    let separator = if target.contains('?') { '&' } else { '?' };
    format!(
        "{}{}{}={}",
        target,
        separator,
        name,
        crate::domain::web::checks::INJECTION_PLACEHOLDER
    )
}

fn push_point(points: &mut Vec<InjectionPoint>, point: InjectionPoint) {
    if !points.iter().any(|seen| {
        seen.url == point.url && seen.param == point.param && seen.method == point.method
    }) {
        points.push(point);
    }
}

fn input_names(inner: &str) -> Vec<String> {
    const MAX_FIELDS: usize = 12;
    let mut names = Vec::new();
    let mut rest = inner;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        let Some(close) = rest.find('>') else {
            break;
        };
        let tag = &rest[..close];
        let lower = tag.to_ascii_lowercase();
        let token = lower
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        rest = &rest[close + 1..];
        if token != "input" && token != "textarea" && token != "select" {
            continue;
        }
        let kind = attribute(tag, "type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "submit" | "button" | "reset" | "image" | "file" | "checkbox" | "radio"
        ) {
            continue;
        }
        let Some(name) = attribute(tag, "name") else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() && !names.iter().any(|seen| seen == name) {
            names.push(name.to_string());
        }
        if names.len() >= MAX_FIELDS {
            break;
        }
    }
    names
}

pub fn script_urls(html: &str, base_url: &str) -> Vec<String> {
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };

    let mut urls = Vec::new();
    let mut rest = html;
    while let Some(index) = rest.find('<') {
        rest = &rest[index + 1..];
        let Some(close) = rest.find('>') else {
            break;
        };
        let tag = &rest[..close];
        let lower = tag.to_ascii_lowercase();
        let token = lower
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        if token == "script"
            && let Some(src) = attribute(tag, "src")
        {
            push_script(&mut urls, &src, base_url, &origin);
        }
        rest = &rest[close + 1..];
        if urls.len() >= MAX_SCRIPTS {
            break;
        }
    }

    urls
}

fn push_script(urls: &mut Vec<String>, src: &str, base_url: &str, origin: &str) {
    let Some(absolute) = resolve(src, base_url, origin) else {
        return;
    };
    if !urls.contains(&absolute) {
        urls.push(absolute);
    }
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search = 0;
    while let Some(offset) = lower[search..].find(name) {
        let index = search + offset;
        let after = index + name.len();
        let value = boundary_ok(&lower, index)
            .then(|| attribute_value(&tag[after..]))
            .flatten();
        if let Some(value) = value {
            return Some(value);
        }
        search = after;
    }
    None
}

fn boundary_ok(lower: &str, index: usize) -> bool {
    index == 0
        || !lower[..index]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn attribute_value(rest: &str) -> Option<String> {
    let rest = rest.trim_start().strip_prefix('=')?;
    let rest = rest.trim_start();
    let value = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        stripped.split('\'').next().unwrap_or("")
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("")
    };
    Some(value.to_string())
}

fn resolve(src: &str, base_url: &str, origin: &str) -> Option<String> {
    let src = src.trim();
    if src.is_empty() || src.starts_with("data:") || src.starts_with("javascript:") {
        return None;
    }

    let candidate = if src.starts_with("http://") || src.starts_with("https://") {
        src.to_string()
    } else if let Some(rest) = src.strip_prefix("//") {
        let scheme = &base_url[..=base_url.find("://")?];
        format!("{}{}", scheme, rest)
    } else if src.starts_with('/') {
        format!("{}{}", origin, src)
    } else {
        let without_query = base_url.split('?').next().unwrap_or(base_url);
        if src.starts_with('?') {
            format!("{}{}", without_query, src)
        } else {
            let directory = without_query
                .rfind('/')
                .filter(|slash| *slash >= origin.len())
                .map(|slash| &without_query[..slash])
                .unwrap_or(origin);
            format!("{}/{}", directory, src.trim_start_matches("./"))
        }
    };

    candidate.starts_with(origin).then_some(candidate)
}

fn origin_of(base_url: &str) -> Option<String> {
    let scheme_end = base_url.find("://")?;
    let host_start = scheme_end + 3;
    let host_end = base_url[host_start..]
        .find('/')
        .map(|index| host_start + index)
        .unwrap_or(base_url.len());
    Some(base_url[..host_end].to_string())
}

/// Same-origin API paths embedded in a JS bundle across common REST/GraphQL
/// route prefixes (`/api/`, `/v1/`, `/v2/`, `/v3/`, `/graphql`, `/rest/`,
/// `/internal/`). Minified bundles keep these as string constants.
pub fn api_endpoints(js: &str, base_url: &str) -> Vec<String> {
    const MAX_ENDPOINTS: usize = 60;
    const PREFIXES: &[&str] = &[
        "/api/",
        "/v1/",
        "/v2/",
        "/v3/",
        "/rest/",
        "/internal/",
        "/graphql",
    ];
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };

    let mut endpoints = Vec::new();
    for prefix in PREFIXES {
        let mut rest = js;
        while let Some(index) = rest.find(prefix) {
            // Skip full cross-origin URLs like `https://cdn.example.com/api/ignored`
            // unless the host matches our origin.
            let before = &rest[..index];
            let preceding_host_mismatch = before
                .rsplit(['"', '\'', '`', ' ', '(', '\n'])
                .next()
                .is_some_and(|token| {
                    (token.starts_with("http://") || token.starts_with("https://"))
                        && !token.starts_with(&origin)
                });
            let after = &rest[index + prefix.len()..];
            if !preceding_host_mismatch {
                let tail: String = after
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric()
                            || *c == '/'
                            || *c == '-'
                            || *c == '_'
                            || *c == '.'
                    })
                    .collect();
                let clean_tail = tail.trim_end_matches('/');
                let path = if *prefix == "/graphql" {
                    format!("/graphql{clean_tail}")
                } else {
                    format!("{prefix}{clean_tail}")
                };
                if path.len() > prefix.len() || *prefix == "/graphql" {
                    let url = format!("{origin}{path}");
                    if !endpoints.contains(&url) {
                        endpoints.push(url);
                    }
                }
            }
            rest = after;
            if endpoints.len() >= MAX_ENDPOINTS {
                return endpoints;
            }
        }
    }
    endpoints
}

/// Origins listed in a CSP `connect-src` directive (falling back to
/// `default-src`). Only absolute http(s) origins are returned: `'self'`,
/// scheme-only sources, and wildcards are left to the caller's scope rules.
pub fn csp_connect_origins(csp: &str, base_url: &str) -> Vec<String> {
    const MAX_ORIGINS: usize = 16;
    let base_origin = origin_of(base_url).unwrap_or_default();
    let mut directives = csp.split(';').filter_map(|part| {
        let mut tokens = part.split_whitespace();
        let name = tokens.next()?.to_ascii_lowercase();
        Some((name, tokens))
    });
    let mut collected: Vec<&str> = Vec::new();
    for (name, tokens) in &mut directives {
        if name == "connect-src" {
            collected = tokens.collect();
            break;
        }
        if name == "default-src" {
            collected = tokens.collect();
        }
    }
    let mut origins = Vec::new();
    for token in collected {
        let Some(origin) = parse_origin(token) else {
            continue;
        };
        if origin != base_origin && !origins.contains(&origin) {
            origins.push(origin);
        }
        if origins.len() >= MAX_ORIGINS {
            break;
        }
    }
    origins
}

/// Absolute http(s) origins embedded in a JavaScript bundle or HTML body.
pub fn embedded_origins(text: &str, base_url: &str) -> Vec<String> {
    const MAX_ORIGINS: usize = 32;
    let base_origin = origin_of(base_url).unwrap_or_default();
    let mut origins = Vec::new();
    for scheme in ["https://", "http://"] {
        let mut rest = text;
        while let Some(index) = rest.find(scheme) {
            rest = &rest[index..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | '(')
                })
                .unwrap_or(rest.len());
            if let Some(origin) = parse_origin(&rest[..end])
                && origin != base_origin
                && !origins.contains(&origin)
            {
                origins.push(origin);
                if origins.len() >= MAX_ORIGINS {
                    return origins;
                }
            }
            rest = &rest[scheme.len()..];
        }
    }
    origins
}

fn parse_origin(raw: &str) -> Option<String> {
    let raw = raw.trim().trim_end_matches(['/', ',', ';']);
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty()
        || authority.contains('*')
        || authority.contains('$')
        || authority.contains('{')
        || authority.contains('}')
        || authority.contains(' ')
    {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    Some(format!("{scheme}://{authority}"))
}

/// Extract same-origin paths listed in `robots.txt` (`Disallow:` and `Allow:`).
pub fn robots_paths(body: &str, base_url: &str) -> Vec<String> {
    const MAX_ROBOTS: usize = 64;
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if key != "disallow" && key != "allow" {
            continue;
        }
        let path = val.trim();
        if !path.starts_with('/') || path == "/" || path.contains('*') || path.contains('$') {
            continue;
        }
        let full = format!("{origin}{}", path.trim_end_matches('/'));
        if !urls.contains(&full) {
            urls.push(full);
        }
        if urls.len() >= MAX_ROBOTS {
            break;
        }
    }
    urls
}

/// Extract same-origin URLs from `sitemap.xml` `<loc>...</loc>` entries.
pub fn sitemap_urls(body: &str, base_url: &str) -> Vec<String> {
    const MAX_SITEMAP: usize = 100;
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + "<loc>".len()..];
        let Some(end) = after.find("</loc>") else {
            break;
        };
        let loc = after[..end].trim();
        if loc.starts_with(&origin) {
            let clean = loc.trim_end_matches('/').to_string();
            if !urls.contains(&clean) {
                urls.push(clean);
            }
        }
        rest = &after[end + "</loc>".len()..];
        if urls.len() >= MAX_SITEMAP {
            break;
        }
    }
    urls
}

/// Parse an OpenAPI / Swagger JSON document into concrete `InjectionPoint`s
/// (query params, JSON request bodies, and XML request bodies so `XxeCheck`
/// and API checks can probe real API endpoints).
pub fn openapi_injection_points(spec: &[u8], base_url: &str) -> Vec<InjectionPoint> {
    const MAX_OPENAPI_POINTS: usize = 48;
    let Some(origin) = origin_of(base_url) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(spec) else {
        return Vec::new();
    };
    let Some(paths) = doc.get("paths").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut points = Vec::new();
    for (route, methods) in paths {
        if !route.starts_with('/') {
            continue;
        }
        let concrete_route = route
            .replace("{id}", "1")
            .replace("{slug}", "sample")
            .replace("{uuid}", "00000000-0000-0000-0000-000000000001");
        if concrete_route.contains('{') {
            continue;
        }
        let Some(methods_obj) = methods.as_object() else {
            continue;
        };
        let url_base = format!("{origin}{concrete_route}");
        for (verb, op) in methods_obj {
            let Some(http_method) = crate::domain::web::ports::HttpMethod::parse(verb) else {
                continue;
            };
            if let Some(params) = op.get("parameters").and_then(|v| v.as_array()) {
                for param in params {
                    let location = param.get("in").and_then(|v| v.as_str()).unwrap_or("");
                    let Some(name) = param.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if location == "query" && valid_param(name) {
                        push_point(
                            &mut points,
                            InjectionPoint {
                                url: query_with(&url_base, name),
                                param: name.to_string(),
                                method: http_method,
                                body: None,
                            },
                        );
                    }
                    if points.len() >= MAX_OPENAPI_POINTS {
                        return points;
                    }
                }
            }
            if let Some(content) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.as_object())
            {
                if content.keys().any(|ct| ct.contains("xml")) {
                    push_point(
                        &mut points,
                        InjectionPoint {
                            url: url_base.clone(),
                            param: "xml".to_string(),
                            method: crate::domain::web::ports::HttpMethod::Post,
                            body: Some(format!(
                                "<request>{}</request>",
                                crate::domain::web::checks::INJECTION_PLACEHOLDER
                            )),
                        },
                    );
                } else if let Some(json_media) = content
                    .iter()
                    .find(|(ct, _)| ct.contains("json"))
                    .map(|(_, v)| v)
                    && let Some(props) = json_media
                        .get("schema")
                        .and_then(|s| s.get("properties"))
                        .and_then(|p| p.as_object())
                {
                    for field in props.keys().take(4) {
                        let body = format!(
                            "{{\"{field}\":\"{}\"}}",
                            crate::domain::web::checks::INJECTION_PLACEHOLDER
                        );
                        push_point(
                            &mut points,
                            InjectionPoint {
                                url: url_base.clone(),
                                param: field.clone(),
                                method: http_method,
                                body: Some(body),
                            },
                        );
                        if points.len() >= MAX_OPENAPI_POINTS {
                            return points;
                        }
                    }
                }
            }
            if points.len() >= MAX_OPENAPI_POINTS {
                return points;
            }
        }
    }
    points
}

/// Query-string parameter names a bundle writes into API calls, e.g.
/// `params.set("categorySlug", v)` or `.append('tagTitles', g)`. Minified
/// bundles keep these as string literals next to the route, so scanning for the
/// writer argument recovers the real parameter names `api_endpoints` cannot see.
pub fn query_param_names(js: &str) -> Vec<String> {
    const MAX_PARAMS: usize = 24;
    let mut names: Vec<String> = Vec::new();
    for method in [".set(", ".append("] {
        let mut rest = js;
        while let Some(index) = rest.find(method) {
            let after = &rest[index + method.len()..];
            if let Some(name) = leading_string_literal(after)
                && valid_param(&name)
                && !names.contains(&name)
            {
                names.push(name);
            }
            rest = after;
            if names.len() >= MAX_PARAMS {
                return names;
            }
        }
    }
    // Literal query pairs in route strings: `?status=${s}&page=${p}`.
    let mut rest = js;
    while let Some(index) = rest.find(['?', '&']) {
        let after = &rest[index + 1..];
        let name: String = after.chars().take_while(|c| is_param_char(*c)).collect();
        if !name.is_empty()
            && after[name.len()..].starts_with('=')
            && valid_param(&name)
            && !names.contains(&name)
        {
            names.push(name);
            if names.len() >= MAX_PARAMS {
                break;
            }
        }
        rest = after;
    }
    names
}

/// Same-origin API routes from a bundle, each paired with the query parameter
/// names the bundle uses, as GET injection points. Turns "the route exists" into
/// "test its parameters" so the XSS/SQLi/SSRF/redirect checks have a target.
pub fn api_injection_points(js: &str, base_url: &str) -> Vec<InjectionPoint> {
    const MAX_POINTS: usize = 48;
    let endpoints = api_endpoints(js, base_url);
    let names = query_param_names(js);
    if endpoints.is_empty() || names.is_empty() {
        return Vec::new();
    }
    let mut points: Vec<InjectionPoint> = Vec::new();
    'outer: for endpoint in &endpoints {
        for name in &names {
            let url = format!(
                "{}?{}={}",
                endpoint,
                name,
                crate::domain::web::checks::INJECTION_PLACEHOLDER
            );
            if !points
                .iter()
                .any(|seen| seen.url == url && seen.param == *name)
            {
                points.push(InjectionPoint {
                    url,
                    param: name.clone(),
                    method: crate::domain::web::ports::HttpMethod::Get,
                    body: None,
                });
            }
            if points.len() >= MAX_POINTS {
                break 'outer;
            }
        }
    }
    points
}

fn leading_string_literal(after: &str) -> Option<String> {
    let trimmed = after.trim_start();
    let quote = trimmed.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &trimmed[quote.len_utf8()..];
    let end = inner.find(quote)?;
    Some(inner[..end].to_string())
}

fn valid_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 40 && name.chars().all(is_param_char)
}

fn is_param_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '[' || c == ']'
}

pub fn is_source_map(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => return false,
    };
    object.contains_key("mappings")
        && (object.contains_key("sources") || object.contains_key("sourcesContent"))
}

/// Known third-party bundles. Their source maps expose a public library's
/// source, not the target's own code, so they are noise for a bug-bounty report.
pub fn is_vendor_bundle(url: &str) -> bool {
    const VENDORS: &[&str] = &[
        "bootstrap",
        "jquery",
        "popper",
        "lodash",
        "moment",
        "aos",
        "swiper",
        "owl",
        "wow",
        "magnific",
        "waypoints",
        "isotope",
        "select2",
        "datatables",
        "slick",
        "fontawesome",
        "lightbox",
        "counterup",
        "easing",
        "imagesloaded",
        "particles",
        "gsap",
        "chart",
        "typed",
        "scrollreveal",
        "animate",
    ];
    let lower = url.to_ascii_lowercase();
    VENDORS.iter().any(|vendor| lower.contains(vendor))
}

pub fn source_map_has_app_sources(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("sources")
        .and_then(|sources| sources.as_array())
        .into_iter()
        .flatten()
        .filter_map(|source| source.as_str())
        .any(|source| {
            let lower = source.to_ascii_lowercase();
            !lower.contains("node_modules/") && !lower.contains("(webpack)")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_bundle_detection() {
        assert!(is_vendor_bundle(
            "https://invest.example/vesperr/vendor/aos/aos.js"
        ));
        assert!(is_vendor_bundle("https://x/bootstrap.bundle.min.js"));
        assert!(!is_vendor_bundle("https://x/assets/app.main.js"));
    }

    #[test]
    fn extracts_connect_src_and_embedded_origins() {
        let csp = "default-src 'self'; connect-src 'self' https://workers.example.com https://analytics.example.com https://challenges.cloudflare.com; img-src *";
        let origins = csp_connect_origins(csp, "https://example.com/");
        assert_eq!(
            origins,
            vec![
                "https://workers.example.com".to_string(),
                "https://analytics.example.com".to_string(),
                "https://challenges.cloudflare.com".to_string(),
            ]
        );
        let js = r#"fetch("https://workers.example.com/feedback");const api="https://API.example.com:8443/v1";"#;
        assert_eq!(
            embedded_origins(js, "https://example.com/"),
            vec![
                "https://workers.example.com".to_string(),
                "https://api.example.com:8443".to_string(),
            ]
        );
        assert!(
            csp_connect_origins("connect-src 'self' https:", "https://example.com/").is_empty()
        );
    }

    #[test]
    fn extracts_api_endpoints_from_a_bundle() {
        let js = r#"fetch("/api/products").then(r=>r.json());const h="/api/health";x(`/api/orders/`);y("https://cdn.example.com/api/ignored")"#;
        let found = api_endpoints(js, "https://example.com/");
        assert!(found.contains(&"https://example.com/api/products".to_string()));
        assert!(found.contains(&"https://example.com/api/health".to_string()));
        assert!(found.contains(&"https://example.com/api/orders".to_string()));
        assert!(api_endpoints("no endpoints here", "https://example.com/").is_empty());
    }

    #[test]
    fn query_param_names_reads_literal_query_pairs() {
        let js =
            r#"fetch(`/api/orders?status=${s}&page=${p}`);const u="/api/list?sort=asc&limit=10";"#;
        let names = query_param_names(js);
        assert!(names.contains(&"status".to_string()));
        assert!(names.contains(&"page".to_string()));
        assert!(names.contains(&"sort".to_string()));
        assert!(names.contains(&"limit".to_string()));
    }

    #[test]
    fn builds_injection_points_from_api_bundle_param_names() {
        let js = r#"
            let t = new URLSearchParams();
            t.set("categorySlug", p);
            t.set("tagTitles", g);
            t.set('filterFieldPath', x);
            t.set("filterValue", p);
            t.append("contentTypeQuery", x);
            fetch(`/api/page-builder/article?${t.toString()}`, {cache:"no-store"});
        "#;
        let points = api_injection_points(js, "https://shop.example.com/");
        let urls: Vec<&str> = points.iter().map(|point| point.url.as_str()).collect();
        assert!(urls.contains(
            &"https://shop.example.com/api/page-builder/article?categorySlug=__creed_probe__"
        ));
        assert!(urls.contains(
            &"https://shop.example.com/api/page-builder/article?filterFieldPath=__creed_probe__"
        ));
        assert!(urls.contains(
            &"https://shop.example.com/api/page-builder/article?contentTypeQuery=__creed_probe__"
        ));
        assert!(
            points
                .iter()
                .all(|point| point.method == crate::domain::web::ports::HttpMethod::Get)
        );
    }

    #[test]
    fn api_injection_points_need_both_endpoint_and_param() {
        assert!(api_injection_points("fetch('/api/x')", "https://e.com/").is_empty());
        assert!(api_injection_points("t.set('q',x)", "https://e.com/").is_empty());
    }

    #[test]
    fn recovers_injection_points_from_forms_and_query_links() {
        let html = r#"
            <form action="/search" method="GET">
              <input type="text" name="q">
              <input type="hidden" name="lang" value="en">
              <input type="submit" name="go">
            </form>
            <form action="/login" method="post"><input name="user"></form>
            <a href="/product?id=7&view=full">product</a>
        "#;
        let points = injection_points(html, "https://example.com/");
        let urls: Vec<&str> = points.iter().map(|point| point.url.as_str()).collect();
        assert!(urls.contains(&"https://example.com/search?q=__creed_probe__"));
        assert!(urls.contains(&"https://example.com/search?lang=__creed_probe__"));
        assert!(urls.contains(&"https://example.com/product?id=__creed_probe__"));
        assert!(urls.contains(&"https://example.com/product?view=__creed_probe__"));
        assert!(!urls.iter().any(|url| url.contains("go=")));
        let post = points
            .iter()
            .find(|point| point.url == "https://example.com/login")
            .expect("post point");
        assert_eq!(post.method, crate::domain::web::ports::HttpMethod::Post);
        assert_eq!(post.param, "user");
        assert_eq!(post.body.as_deref(), Some("user=__creed_probe__"));
    }

    #[test]
    fn resolves_query_only_and_relative_links_against_the_page() {
        let page = "https://example.com/blog/post";
        let html = r#"<a href="?page=2">next</a><a href="edit">edit</a>"#;
        let urls = link_urls(html, page);
        assert!(urls.contains(&"https://example.com/blog/post?page=2".to_string()));
        assert!(urls.contains(&"https://example.com/blog/edit".to_string()));
    }

    #[test]
    fn extracts_and_resolves_relative_scripts() {
        let html = r#"
            <script src="/static/app.js"></script>
            <script src="vendor.js" defer></script>
            <script>inline()</script>
            <script src="//cdn.example.com/remote.js"></script>
            <script src="https://example.com/typed.js" type="module"></script>
        "#;
        let urls = script_urls(html, "https://example.com/");
        assert_eq!(
            urls,
            vec![
                "https://example.com/static/app.js".to_string(),
                "https://example.com/vendor.js".to_string(),
                "https://example.com/typed.js".to_string(),
            ]
        );
    }

    #[test]
    fn drops_cross_origin_and_non_script_schemes() {
        let html = r#"
            <script src="https://other.example.net/lib.js"></script>
            <script src="data:text/javascript,alert(1)"></script>
            <script src=""></script>
        "#;
        assert!(script_urls(html, "https://example.com/").is_empty());
    }

    #[test]
    fn ignores_similar_attribute_names() {
        let html = r#"<script data-src="/ignored.js" src="/real.js"></script>"#;
        assert_eq!(
            script_urls(html, "https://example.com/"),
            vec!["https://example.com/real.js".to_string()]
        );
    }

    #[test]
    fn handles_ports_and_nested_paths() {
        let html = r#"<script src="../shared.js"></script>"#;
        assert_eq!(
            script_urls(html, "https://example.com:8443/app/page"),
            vec!["https://example.com:8443/app/../shared.js".to_string()]
        );
    }

    #[test]
    fn recognizes_source_maps_by_shape() {
        assert!(is_source_map(
            br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA","sourcesContent":["x"]}"#
        ));
        assert!(is_source_map(
            br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#
        ));
        assert!(!is_source_map(br#"{"ok":true}"#));
        assert!(!is_source_map(b"not json"));
    }

    #[test]
    fn only_app_bearing_source_maps_count_as_app_sources() {
        assert!(source_map_has_app_sources(
            br#"{"sources":["webpack:///./src/checkout.ts"],"mappings":"AA"}"#
        ));
        assert!(!source_map_has_app_sources(
            br#"{"sources":["webpack:///./node_modules/react/index.js"],"mappings":"AA"}"#
        ));
        assert!(!source_map_has_app_sources(b"not json"));
    }

    #[test]
    fn extracts_same_origin_links_and_drops_noise() {
        let html = r##"
            <a href="/about">About</a>
            <a href="contact.html">Contact</a>
            <a href="#top">Top</a>
            <a href="mailto:x@example.com">Mail</a>
            <a href="https://other.example.net/x">Offsite</a>
            <area href="/map">
            <link href="/style.css">
        "##;
        let urls = link_urls(html, "https://example.com/dir/");
        assert_eq!(
            urls,
            vec![
                "https://example.com/about".to_string(),
                "https://example.com/dir/contact.html".to_string(),
                "https://example.com/map".to_string(),
            ]
        );
    }

    #[test]
    fn link_urls_are_deduped_and_fragment_free() {
        let html = r##"<a href="/a#one">1</a><a href="/a#two">2</a><a href="/a">3</a>"##;
        assert_eq!(
            link_urls(html, "https://example.com/"),
            vec!["https://example.com/a".to_string()]
        );
    }

    #[test]
    fn preserves_url_path_case_and_multiline_tags() {
        let html = "<a\n  href=\"/App/Index\">x</a><SCRIPT src=\"/Main.JS\"></SCRIPT>";
        assert_eq!(
            link_urls(html, "https://example.com/"),
            vec!["https://example.com/App/Index".to_string()]
        );
        assert_eq!(
            script_urls(html, "https://example.com/"),
            vec!["https://example.com/Main.JS".to_string()]
        );
    }

    #[test]
    fn extracts_modern_api_prefixes_robots_sitemap_and_openapi() {
        let js = r#"fetch("/v2/orders");axios.get("/graphql");const u="/rest/users";"#;
        let eps = api_endpoints(js, "https://app.example.com/");
        assert!(eps.contains(&"https://app.example.com/v2/orders".to_string()));
        assert!(eps.contains(&"https://app.example.com/graphql".to_string()));
        assert!(eps.contains(&"https://app.example.com/rest/users".to_string()));

        let robots =
            "User-agent: *\nDisallow: /internal-panel/\nAllow: /public/docs\nDisallow: /wild/*\n";
        let r = robots_paths(robots, "https://app.example.com/");
        assert_eq!(
            r,
            vec![
                "https://app.example.com/internal-panel".to_string(),
                "https://app.example.com/public/docs".to_string(),
            ]
        );

        let sitemap = "<urlset><url><loc>https://app.example.com/pricing/</loc></url><url><loc>https://other.invalid/x</loc></url></urlset>";
        assert_eq!(
            sitemap_urls(sitemap, "https://app.example.com/"),
            vec!["https://app.example.com/pricing".to_string()]
        );

        let spec = br#"{
          "openapi": "3.0.0",
          "paths": {
            "/api/items/{id}": {
              "get": { "parameters": [{ "name": "filter", "in": "query" }] },
              "post": { "requestBody": { "content": { "application/xml": {} } } }
            },
            "/api/users": {
              "put": { "requestBody": { "content": { "application/json": { "schema": { "properties": { "name": { "type": "string" } } } } } } }
            }
          }
        }"#;
        let pts = openapi_injection_points(spec, "https://app.example.com/");
        assert!(
            pts.iter()
                .any(|p| p.url == "https://app.example.com/api/items/1?filter=__creed_probe__")
        );
        assert!(
            pts.iter()
                .any(|p| p.body.as_deref() == Some("<request>__creed_probe__</request>"))
        );
        assert!(
            pts.iter().any(
                |p| p.method == crate::domain::web::ports::HttpMethod::Put && p.param == "name"
            )
        );
    }
}
