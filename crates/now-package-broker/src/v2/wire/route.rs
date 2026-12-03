//! Matching a request to its endpoint ([§endpoints]).
//!
//! [§endpoints]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#endpoints

use core::fmt;

use now_policy_api::v2;

/// The row of the endpoint table a request matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub endpoint: v2::Endpoint,
    /// What the `{OperationId}` of the path names, for a row whose path has one.
    pub operation: Option<Result<v2::Identifier, OperationNotFound>>,
}

/// The method and path of the request match no row of the endpoint table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownEndpoint;

impl fmt::Display for UnknownEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("method and path match no endpoint")
    }
}

impl core::error::Error for UnknownEndpoint {}

/// The path names no operation, because the characters at its `{OperationId}` are not an identifier ([§endpoints]).
///
/// The broker holds no operation with such an id, so the request is `OperationNotFound` ([§status], [§cancel]) unless
/// an earlier outcome of [§errors] applies to it.
///
/// [§endpoints]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#endpoints
/// [§status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
/// [§cancel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#cancel
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationNotFound;

impl fmt::Display for OperationNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("path names no operation")
    }
}

impl core::error::Error for OperationNotFound {}

/// Returns the row of the endpoint table that a request line's method and target match ([§endpoints]).
///
/// The target is the path, optionally followed by a query, which is ignored ([§transport]).
/// Neither is decoded or normalized.
///
/// [§endpoints]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#endpoints
/// [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
pub fn route(method: &str, target: &str) -> Result<Route, UnknownEndpoint> {
    let path = target.split_once('?').map_or(target, |(path, _query)| path);

    v2::Endpoint::ALL
        .into_iter()
        .filter(|endpoint| endpoint.method().as_str() == method)
        .find_map(|endpoint| {
            let operation_id = match_path(endpoint.path(), path)?;

            Some(Route {
                endpoint,
                operation: operation_id.map(|id| v2::Identifier::parse(id).map_err(|_| OperationNotFound)),
            })
        })
        .ok_or(UnknownEndpoint)
}

/// Returns the characters of `path` at the `{OperationId}` of `template`, or `Some(None)` for a template without one,
/// when the path matches the template.
fn match_path<'a>(template: &str, path: &'a str) -> Option<Option<&'a str>> {
    let Some((before, after)) = template.split_once("{OperationId}") else {
        return (template == path).then_some(None);
    };

    let operation_id = path.strip_prefix(before)?.strip_suffix(after)?;

    (!operation_id.is_empty() && !operation_id.contains('/')).then_some(Some(operation_id))
}

#[cfg(test)]
mod tests {
    use now_policy_api::v2::ClientRequirement::{Any, Authenticated, ElevatedAdministrator};
    use now_policy_api::v2::Endpoint;

    use super::*;

    const NONE: &[&str] = &[];

    /// A row of the table of "Endpoints".
    struct Row {
        method: &'static str,
        path: &'static str,
        body_limit: usize,
        client: v2::ClientRequirement,
        endpoint: Endpoint,
        /// The characters of `path` at `{OperationId}`, for a row whose path has one.
        operation_id: Option<&'static str>,
    }

    /// A row whose path has no `{OperationId}`.
    const fn row(
        method: &'static str,
        path: &'static str,
        body_limit: usize,
        client: v2::ClientRequirement,
        endpoint: Endpoint,
    ) -> Row {
        Row {
            method,
            path,
            body_limit,
            client,
            endpoint,
            operation_id: None,
        }
    }

    /// The table of "Endpoints", with `op-1` at `{OperationId}`.
    const ROWS: [Row; 10] = [
        row("GET", "/v2/health", 0, Any, Endpoint::Health),
        row("GET", "/v2/capabilities", 0, Authenticated, Endpoint::Capabilities),
        row(
            "POST",
            "/v2/package-requests/evaluate",
            262_144,
            Authenticated,
            Endpoint::Evaluate,
        ),
        row(
            "POST",
            "/v2/package-requests/execute",
            262_144,
            Authenticated,
            Endpoint::Execute,
        ),
        row(
            "POST",
            "/v2/package-requests/execute-bypass",
            262_144,
            Authenticated,
            Endpoint::ExecuteBypass,
        ),
        Row {
            operation_id: Some("op-1"),
            ..row("GET", "/v2/operations/op-1", 0, Authenticated, Endpoint::Status)
        },
        Row {
            operation_id: Some("op-1"),
            ..row("POST", "/v2/operations/op-1/cancel", 0, Authenticated, Endpoint::Cancel)
        },
        row("GET", "/v2/policy/management", 0, Authenticated, Endpoint::Management),
        row(
            "POST",
            "/v2/policy/validate",
            33_554_432,
            Authenticated,
            Endpoint::Validate,
        ),
        row(
            "POST",
            "/v2/policy",
            33_554_432,
            ElevatedAdministrator,
            Endpoint::Replace,
        ),
    ];

    fn named(endpoint: Endpoint, operation_id: &str) -> Result<Route, UnknownEndpoint> {
        Ok(Route {
            endpoint,
            operation: Some(Ok(v2::Identifier::parse(operation_id).expect("identifier"))),
        })
    }

    fn plain(endpoint: Endpoint) -> Result<Route, UnknownEndpoint> {
        Ok(Route {
            endpoint,
            operation: None,
        })
    }

    fn expected(row: &Row) -> Result<Route, UnknownEndpoint> {
        Ok(Route {
            endpoint: row.endpoint,
            operation: row
                .operation_id
                .map(|id| Ok(v2::Identifier::parse(id).expect("identifier"))),
        })
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn every_row_is_matched_by_its_method_and_path() {
        let unmatched: Vec<&str> = ROWS
            .iter()
            .filter(|row| route(row.method, row.path) != expected(row))
            .map(|row| row.path)
            .collect();

        assert_eq!(unmatched, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn every_row_has_the_body_limit_of_the_table() {
        let limits: Vec<(&str, usize)> = ROWS.iter().map(|row| (row.path, row.endpoint.body_limit())).collect();
        let table: Vec<(&str, usize)> = ROWS.iter().map(|row| (row.path, row.body_limit)).collect();

        assert_eq!(limits, table);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn every_row_has_the_client_of_the_table() {
        let clients: Vec<(&str, v2::ClientRequirement)> =
            ROWS.iter().map(|row| (row.path, row.endpoint.client())).collect();
        let table: Vec<(&str, v2::ClientRequirement)> = ROWS.iter().map(|row| (row.path, row.client)).collect();

        assert_eq!(clients, table);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn table_has_every_endpoint() {
        let endpoints: Vec<Endpoint> = ROWS.iter().map(|row| row.endpoint).collect();

        assert_eq!(endpoints, Endpoint::ALL);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn path_of_a_row_with_another_method_is_unknown_endpoint() {
        let matched: Vec<String> = ROWS
            .iter()
            .flat_map(|row| {
                [
                    "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get", "post", "Get", "Post", "",
                ]
                .into_iter()
                .filter(move |method| *method != row.method)
                .map(move |method| (method, row.path))
            })
            .filter(|(method, path)| route(method, path) != Err(UnknownEndpoint))
            .map(|(method, path)| format!("{method} {path}"))
            .collect();

        assert_eq!(matched, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn path_with_other_characters_is_unknown_endpoint() {
        let paths = [
            "",
            "/",
            "/v2",
            "/v2/",
            "v2/health",
            " /v2/health",
            "/v2/health ",
            "/v2/health/",
            "/v2//health",
            "//v2/health",
            "/v2/Health",
            "/V2/health",
            "/v1/health",
            "/v2/healt",
            "/v2/healthy",
            "/v2/%68ealth",
            "/v2/health%20",
            "/v2/./health",
            "/v2/policy/../health",
            "/v2/health#top",
            "/v2/health;x=1",
            "/v2/package-requests",
            "/v2/package-requests/",
            "/v2/package-requests/evaluate/",
            "/v2/package-requests/execute_bypass",
            "/v2/package-requests/execute%2Dbypass",
            "/v2/operations",
            "/v2/operations/",
            "/v2/operations//cancel",
            "/v2/operations/op-1/",
            "/v2/operations/op-1/status",
            "/v2/operations/op-1/Cancel",
            "/v2/operations/op-1/cancel/",
            "/v2/operations/op-1/cancel/cancel",
            "/v2/operations/op-1%2Fcancel/x",
            "/v2/policy/",
            "/v2/policy/management/",
            "/v2/policy/validate/",
        ];

        let matched: Vec<String> = paths
            .into_iter()
            .flat_map(|path| [("GET", path), ("POST", path)])
            .filter(|(method, path)| route(method, path) != Err(UnknownEndpoint))
            .map(|(method, path)| format!("{method} {path}"))
            .collect();

        assert_eq!(matched, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §transport
    #[test]
    fn query_is_ignored() {
        let unmatched: Vec<String> = ROWS
            .iter()
            .flat_map(|row| ["?", "?x=1", "?x=1?y=2", "?/cancel", "?/../health", "?%"].map(|query| (row, query)))
            .filter(|(row, query)| route(row.method, &format!("{}{query}", row.path)) != expected(row))
            .map(|(row, query)| format!("{}{query}", row.path))
            .collect();

        assert_eq!(unmatched, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §transport
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    #[test]
    fn path_ends_where_the_query_starts() {
        assert_eq!(
            route("GET", "/v2/operations/op-1?/cancel"),
            named(Endpoint::Status, "op-1")
        );
        assert_eq!(route("POST", "/v2/operations/op-1?/cancel"), Err(UnknownEndpoint));
        assert_eq!(route("POST", "/v2/policy?/validate"), plain(Endpoint::Replace));
        assert_eq!(route("GET", "/v2/healt?h"), Err(UnknownEndpoint));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    #[test]
    fn operation_id_is_the_characters_of_its_segment() {
        let longest = "o".repeat(128);
        let ids = ["a", "0", "Az09._:-", "cancel", "operations", "OP-1", longest.as_str()];

        let wrong: Vec<&str> = ids
            .into_iter()
            .filter(|id| {
                route("GET", &format!("/v2/operations/{id}")) != named(Endpoint::Status, id)
                    || route("POST", &format!("/v2/operations/{id}/cancel")) != named(Endpoint::Cancel, id)
            })
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §endpoints
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §cancel
    #[test]
    fn segment_that_is_no_identifier_names_no_operation() {
        let too_long = "o".repeat(129);
        let segments = [
            "%6Fp-1",
            "op%2D1",
            "op-1%20",
            "op 1",
            "-op",
            ".op",
            "_op",
            ":op",
            ".",
            "..",
            "op~1",
            "op+1",
            "op,1",
            "op;1",
            "op#1",
            "opé",
            "{OperationId}",
            too_long.as_str(),
        ];
        let no_operation = |endpoint| {
            Ok(Route {
                endpoint,
                operation: Some(Err(OperationNotFound)),
            })
        };

        let wrong: Vec<&str> = segments
            .into_iter()
            .filter(|segment| {
                route("GET", &format!("/v2/operations/{segment}")) != no_operation(Endpoint::Status)
                    || route("POST", &format!("/v2/operations/{segment}/cancel")) != no_operation(Endpoint::Cancel)
            })
            .collect();

        assert_eq!(wrong, NONE);
    }
}
