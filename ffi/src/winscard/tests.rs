use std::ptr;

use super::*;

#[test]
fn api_function_table_is_shared_between_calls() {
    let first = GetSCardApiFunctionTable();
    let second = GetSCardApiFunctionTable();

    assert!(ptr::eq(first, &SCARD_API_FUNCTION_TABLE));
    assert!(ptr::eq(second, &SCARD_API_FUNCTION_TABLE));
}
