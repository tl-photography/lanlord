//! Unit tests of `config`.

#![allow(clippy::unwrap_used)]

use super::*;

const EXAMPLE: &str = r#"
default_group = "guest"

[[group]]
name = "lan"
vlan = 1
label = "LAN"

[[group]]
name = "guest"
vlan = 30
"#;

fn parse(text: &str) -> Result<Config, Error> {
    let config: Config = toml::from_str(text).map_err(|error| Error::Parse(error.to_string()))?;
    config.validate()?;
    Ok(config)
}

#[test]
fn example_is_valid() {
    let config = parse(EXAMPLE).unwrap();
    assert_eq!(config.group_names(), ["lan", "guest"]);
    assert_eq!(config.groups[1].vlan, 30);
    assert_eq!(config.groups[0].title(), "LAN");
    assert_eq!(config.groups[1].title(), "guest");
}

#[test]
fn example_file_is_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/groups.toml");
    let config = Config::load(&path).unwrap();
    assert_eq!(config.default_group, "guest");
}

#[test]
fn missing_or_empty_file_means_no_groups() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("groups.toml");
    assert_eq!(Config::load(&path).unwrap(), Config::default());
    fs::write(&path, "").unwrap();
    assert_eq!(Config::load(&path).unwrap(), Config::default());
}

#[test]
fn save_and_load_keep_the_groups() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("groups.toml");
    let config = parse(EXAMPLE).unwrap();
    config.save(&path).unwrap();
    assert_eq!(Config::load(&path).unwrap(), config);
}

#[test]
fn invalid_groups_are_rejected() {
    for (change, reason) in [
        (EXAMPLE.replace("vlan = 30", "vlan = 1"), "duplicate VLAN"),
        (EXAMPLE.replace("vlan = 30", "vlan = 4095"), "VLAN out of range"),
        (
            EXAMPLE.replace("name = \"guest\"", "name = \"lan\""),
            "duplicate name",
        ),
        (
            EXAMPLE.replace("default_group = \"guest\"", "default_group = \"iot\""),
            "unknown default",
        ),
        (
            EXAMPLE.replace("name = \"guest\"", "name = \"gu est\""),
            "invalid name",
        ),
    ] {
        assert!(parse(&change).is_err(), "{reason}");
    }
}

#[test]
fn pruning_stages_are_read() {
    let staged = EXAMPLE.replace(
        "vlan = 30",
        "vlan = 30\nmissing_after_days = 10\nremove_after_days = 21",
    );
    let config = parse(&staged).unwrap();
    assert_eq!(config.groups[1].missing_after_days, Some(10));
    assert_eq!(config.groups[1].remove_after_days, Some(21));
    assert_eq!(config.groups[0].missing_after_days, None);
    assert_eq!(config.groups[0].remove_after_days, None);
}

#[test]
fn the_pruning_stages_must_be_in_order() {
    for (stages, valid) in [
        ("", true),
        ("missing_after_days = 10\n", true),
        ("remove_after_days = 0\n", true),
        ("missing_after_days = 0\nremove_after_days = 0\n", true),
        ("missing_after_days = 21\nremove_after_days = 21\n", false),
        ("missing_after_days = 30\nremove_after_days = 21\n", false),
    ] {
        let text = EXAMPLE.replace("vlan = 30", &format!("vlan = 30\n{stages}"));
        assert_eq!(parse(&text).is_ok(), valid, "{stages}");
    }
}

#[test]
fn subnets_are_read() {
    let network = parse_subnet("192.0.2.0/24").unwrap();
    assert_eq!(network.prefix, 24);
    assert!(network.contains("192.0.2.77".parse().unwrap()));
    assert!(parse_subnet("192.0.2.0").is_none());
    assert!(parse_subnet("192.0.2.0/33").is_none());
    assert!(parse_subnet("nonsense/24").is_none());
}
