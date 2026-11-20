use std::ptr;

use super::*;

// oracle: mutant GetSCardApiFunctionTable allocates and leaks a new table per call, or returns NULL or another address than the static table
#[test]
fn api_function_table_is_shared_between_calls() {
    let first = GetSCardApiFunctionTable();
    let second = GetSCardApiFunctionTable();

    assert!(ptr::eq(first, &SCARD_API_FUNCTION_TABLE));
    assert!(ptr::eq(second, &SCARD_API_FUNCTION_TABLE));
}
