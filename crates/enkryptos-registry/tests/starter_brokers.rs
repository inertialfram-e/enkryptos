use enkryptos_registry::load_brokers_from_dir;
use std::path::PathBuf;

#[test]
fn starter_broker_yaml_files_are_valid_and_unique() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let starter_dir = manifest_dir.join("../../brokers/starter");
    let brokers = load_brokers_from_dir(&starter_dir).expect("starter broker YAMLs must be valid");
    assert!(
        brokers.len() >= 10,
        "expected at least 10 starter brokers, found {}",
        brokers.len()
    );
}
