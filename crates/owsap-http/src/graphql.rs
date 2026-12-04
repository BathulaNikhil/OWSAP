//! GraphQL full introspection + safe fuzz.
//!
//! On top of the basic introspection probe (`ClientConfig::
// probe_graphql_introspection`), this drives a full introspection query
//! to enumerate operations (query/mutation/subscription fields) and then
//! performs only READ-ONLY probes:
//!
//! - executes no-argument query fields (authenticated, when auth is
//!   configured) and reports which return data,
//! - re-runs them WITHOUT auth to detect unauthenticated data exposure
//!   (authz probing),
//! - probes query depth abuse: a deeply nested recursive selection is
//!   executed and reported when the server accepts it,
//! - probes alias/complexity abuse with 128 aliases of a single field.
//!
//! Mutations are NEVER executed — only their names are reported from
//! introspection. Writes to a server would cross the safe-fuzz boundary.

use super::{validate_url, AuthProfile, ClientConfig, HttpClient};
use std::collections::{HashMap, HashSet};

const DEPTH_LIMIT: usize = 20;
const ALIAS_COUNT: usize = 128;
const MAX_FIELDS_TO_EXECUTE: usize = 10;

#[derive(Debug, Clone, Default)]
pub struct GraphqlFullReport {
    pub endpoint: String,
    pub introspection: bool,
    pub query_fields: Vec<String>,
    pub mutation_fields: Vec<String>,
    pub subscription_fields: Vec<String>,
    pub type_count: usize,
    /// No-argument query fields executed with auth that returned data.
    pub executed: Vec<String>,
    /// Query fields that returned data WITHOUT any auth headers.
    pub no_auth_data: Vec<String>,
    /// A 20-deep recursive selection returned data (not just errors).
    pub depth_accepted: bool,
    /// A 128-alias selection returned data.
    pub alias_abuse_accepted: bool,
    pub error: Option<String>,
}

struct TypeShape {
    /// (field name, named return type, has required args)
    fields: Vec<(String, String, bool)>,
}

struct Schema {
    query_fields: Vec<String>,
    mutation_fields: Vec<String>,
    subscription_fields: Vec<String>,
    types: HashMap<String, TypeShape>,
    type_count: usize,
}

/// Run the full GraphQL probe against `endpoint`.
pub async fn probe_graphql_full(endpoint: &str, cfg: &ClientConfig) -> GraphqlFullReport {
    let mut report = GraphqlFullReport {
        endpoint: endpoint.to_string(),
        ..GraphqlFullReport::default()
    };
    let parsed = match url::Url::parse(endpoint) {
        Ok(u) => u,
        Err(e) => {
            report.error = Some(format!("invalid graphql url: {e}"));
            return report;
        }
    };
    if let Err(e) = validate_url(&parsed, cfg.allow_private) {
        report.error = Some(e.to_string());
        return report;
    }

    let Some(schema) = fetch_schema(endpoint, cfg).await else {
        report.error = Some("introspection disabled or unparsable".into());
        return report;
    };
    report.introspection = true;
    report.query_fields = schema.query_fields.clone();
    report.mutation_fields = schema.mutation_fields.clone();
    report.subscription_fields = schema.subscription_fields.clone();
    report.type_count = schema.type_count;

    let client = match HttpClient::with_config(cfg.clone()) {
        Ok(c) => c,
        Err(e) => {
            report.error = Some(format!("client build: {e}"));
            return report;
        }
    };
    let has_auth =
        !cfg.auth.headers.is_empty() || cfg.auth.cookie.is_some() || cfg.auth.basic.is_some();

    // Safe read-only execution of no-argument query fields.
    let safe_fields: Vec<&String> = schema
        .query_fields
        .iter()
        .filter(|f| no_args(&schema, f))
        .take(MAX_FIELDS_TO_EXECUTE)
        .collect();
    for field in &safe_fields {
        let query = format!("{{ {field} }}");
        if has_auth {
            if let Some(data) = execute(&client, endpoint, &query, &cfg.auth).await {
                if has_data(&data) {
                    report.executed.push((*field).clone());
                }
            }
        }
        // Authz probing: same query with no credentials.
        let anon = AuthProfile::default();
        if let Some(data) = execute(&client, endpoint, &query, &anon).await {
            if has_data(&data) {
                report.no_auth_data.push((*field).clone());
            }
        }
    }

    // Depth abuse: recursive selection from a query-typed recursive type.
    if let Some(query) = depth_probe_query(&schema) {
        if let Some(data) = execute(&client, endpoint, &query, &cfg.auth).await {
            report.depth_accepted = has_data(&data);
        }
    }

    // Alias/complexity abuse: 128 aliases of one no-arg field.
    if let Some(field) = safe_fields.first() {
        let aliases = (0..ALIAS_COUNT)
            .map(|i| format!("a{i}:{field}"))
            .collect::<Vec<_>>()
            .join(" ");
        let query = format!("{{ {aliases} }}");
        if let Some(data) = execute(&client, endpoint, &query, &cfg.auth).await {
            report.alias_abuse_accepted = has_data(&data);
        }
    }
    report
}

async fn fetch_schema(endpoint: &str, cfg: &ClientConfig) -> Option<Schema> {
    let client = HttpClient::with_config(cfg.clone()).ok()?;
    let query = concat!(
        "query OwsapFull { __schema { ",
        "queryType { fields { name } } ",
        "mutationType { fields { name } } ",
        "subscriptionType { fields { name } } ",
        "types { name kind fields { name ",
        "args { name type { kind ofType { kind } } defaultValue } ",
        "type { name kind ofType { name kind ofType { name kind ofType { name } } } } ",
        "} } } }"
    );
    let data = execute(&client, endpoint, query, &cfg.auth).await?;
    let schema = data.pointer("/data/__schema")?;
    let names_of = |key: &str| -> Vec<String> {
        schema
            .pointer(&format!("/{key}/fields"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut types = HashMap::new();
    let mut type_count = 0usize;
    if let Some(arr) = schema.get("types").and_then(|v| v.as_array()) {
        for t in arr {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.starts_with("__") {
                continue;
            }
            type_count += 1;
            let mut fields = Vec::new();
            if let Some(fa) = t.get("fields").and_then(|v| v.as_array()) {
                for f in fa {
                    let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if fname.starts_with("__") {
                        continue;
                    }
                    let required = f
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter().any(|arg| {
                                arg.get("type")
                                    .and_then(|t| t.get("kind"))
                                    .and_then(|k| k.as_str())
                                    == Some("NON_NULL")
                                    && arg.get("defaultValue").is_none_or(|d| d.is_null())
                            })
                        })
                        .unwrap_or(false);
                    let named = named_type(f.get("type"));
                    fields.push((fname.to_string(), named, required));
                }
            }
            types.insert(name.to_string(), TypeShape { fields });
        }
    }
    if type_count == 0 {
        return None;
    }
    Some(Schema {
        query_fields: names_of("queryType"),
        mutation_fields: names_of("mutationType"),
        subscription_fields: names_of("subscriptionType"),
        types,
        type_count,
    })
}

/// Innermost named type of a GraphQL type reference.
fn named_type(t: Option<&serde_json::Value>) -> String {
    let mut cur = t;
    for _ in 0..5 {
        let Some(v) = cur else { return String::new() };
        if let Some(n) = v.get("name").and_then(|n| n.as_str()) {
            return n.to_string();
        }
        cur = v.get("ofType");
    }
    String::new()
}

fn no_args(schema: &Schema, field: &str) -> bool {
    // Fields without a Query shape entry are assumed no-arg (best effort).
    schema
        .types
        .get("Query")
        .and_then(|shape| shape.fields.iter().find(|(n, _, _)| n == field))
        .map(|(_, _, required)| !*required)
        .unwrap_or(true)
}

fn has_data(body: &serde_json::Value) -> bool {
    body.get("data").map(|d| !d.is_null()).unwrap_or(false)
}

async fn execute(
    client: &HttpClient,
    endpoint: &str,
    query: &str,
    auth: &AuthProfile,
) -> Option<serde_json::Value> {
    let mut req = client.inner.post(endpoint);
    for (k, v) in &auth.headers {
        req = req.header(k.as_str(), v.as_str());
    }
    if let Some(c) = &auth.cookie {
        req = req.header("Cookie", c.as_str());
    }
    if let Some((u, p)) = &auth.basic {
        req = req.basic_auth(u, Some(p));
    }
    let body = serde_json::json!({ "query": query });
    let resp = req.json(&body).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json().await.ok()
}

/// Build a deeply nested recursive query from the schema, or `None`
/// when no query-reachable recursive type with a scalar leaf is found.
fn depth_probe_query(schema: &Schema) -> Option<String> {
    // Collect scalar names per type from named field types that are
    // NOT object-ish: a field is a leaf when its named type has no
    // fields in the schema map (or is a known builtin scalar).
    let is_leaf = |named: &str| -> bool {
        matches!(
            named,
            "String"
                | "Int"
                | "Float"
                | "Boolean"
                | "ID"
                | "Date"
                | "DateTime"
                | "Time"
                | "JSON"
                | "Url"
        ) || !schema.types.contains_key(named)
    };
    // Scalars per recursive type: fields whose named type is a leaf.
    let scalars_of = |shape: &TypeShape| -> Vec<String> {
        shape
            .fields
            .iter()
            .filter(|(_, named, _)| is_leaf(named))
            .map(|(n, _, _)| n.clone())
            .take(8)
            .collect()
    };
    // Find (type, recursive field) reachable from query roots.
    // Simple BFS over named types from query fields.
    let mut reachable: HashSet<String> = HashSet::new();
    // Query field types need the Query shape; find them.
    let query_shape = schema.types.get("Query")?;
    let mut work: Vec<String> = query_shape
        .fields
        .iter()
        .map(|(_, named, _)| named.clone())
        .collect();
    while let Some(t) = work.pop() {
        if !reachable.insert(t.clone()) {
            continue;
        }
        if let Some(shape) = schema.types.get(&t) {
            for (fname, named2, required) in &shape.fields {
                if *required {
                    continue;
                }
                let _ = fname;
                work.push(named2.clone());
            }
        }
    }
    for (tname, shape) in &schema.types {
        if !reachable.contains(tname) {
            continue;
        }
        // recursive field on this type: named type == the type itself,
        // no required args; has scalar leaves for embedding.
        for (fname, named, required) in &shape.fields {
            if *required || named != tname {
                continue;
            }
            let scalars = scalars_of(shape);
            if scalars.is_empty() {
                continue;
            }
            // A query field returning this type.
            let root = query_shape
                .fields
                .iter()
                .find(|(_, qt, req)| qt == tname && !*req)?;
            let root_name = root.0.clone();
            let leaf = scalars.join(" ");
            let mut inner = String::new();
            for _ in 0..DEPTH_LIMIT {
                inner = format!("{fname} {{ {leaf} {inner} }}");
            }
            return Some(format!("{{ {root_name} {{ {leaf} {inner} }} }}"));
        }
    }
    None
}
