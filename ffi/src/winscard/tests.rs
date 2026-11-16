use super::*;

#[test]
fn api_function_table_is_shared_between_calls() {
    let first = GetSCardApiFunctionTable();
    let second = GetSCardApiFunctionTable();

    assert_eq!(first, second);
}
