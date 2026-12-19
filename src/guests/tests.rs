use super::*;

use crate::compare::Present;
use std::path::Path;

const BASE: u64 = 1_700_000_000;

/// An `AppState` over a data directory with the given groups and devices.
fn app(directory: &Path, groups: &str, devices: &str) -> AppState {
    std::fs::write(directory.join("groups.toml"), groups).unwrap();
    std::fs::write(directory.join("devices.toml"), devices).unwrap();
    AppState::load_without_login(directory).unwrap()
}

fn observation(macs: &[&str]) -> Observation {
    Observation {
        present: macs
            .iter()
            .map(|mac| Present {
                mac: (*mac).to_owned(),
                ip: None,
                hostname: String::new(),
            })
            .collect(),
        ..Observation::default()
    }
}

fn seen_file(state: &AppState, lines: &str) {
    std::fs::write(seen_path(state), lines).unwrap();
}

fn names(state: &AppState) -> Vec<String> {
    state
        .devices()
        .unwrap()
        .interfaces
        .iter()
        .map(|interface| interface.name.clone())
        .collect()
}

#[test]
fn names_come_from_the_host_name_or_the_mac() {
    assert_eq!(
        suggested_name("Living Room TV", "aa:bb:cc:dd:ee:ff"),
        "living-room-tv"
    );
    assert_eq!(suggested_name("", "aa:bb:cc:dd:ee:ff"), "device-ddeeff");
    assert_eq!(suggested_name("***", "aa:bb:cc:dd:ee:ff"), "device-ddeeff");
}

#[test]
fn a_taken_name_gets_a_number() {
    let interface = |name: &str| Interface {
        name: name.to_owned(),
        ..Default::default()
    };
    let list = DeviceList {
        interfaces: vec![interface("phone"), interface("Phone-2")],
    };
    assert_eq!(unique_name(&list, "tv"), "tv");
    assert_eq!(unique_name(&list, "phone"), "phone-3");
    let long = "a".repeat(63);
    let list = DeviceList {
        interfaces: vec![interface(&long)],
    };
    assert_eq!(unique_name(&list, &long).len(), 63);
}

#[test]
fn the_default_group_is_pruned_after_30_days_and_other_groups_stay() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1

[[group]]
name = "iot"
vlan = 20
"#,
        r#"[[device]]
name = "phone"
mac = "aa:bb:cc:dd:ee:01"
group = "lan"

[[device]]
name = "plug"
mac = "aa:bb:cc:dd:ee:02"
group = "iot"
"#,
    );
    seen_file(
        &state,
        &format!(
            "aa:bb:cc:dd:ee:01 {}\naa:bb:cc:dd:ee:02 {}\n",
            BASE - 31 * DAY,
            BASE - 400 * DAY
        ),
    );
    let observation = observation(&[]);
    let texts = take_in(&state, &[&observation], true, BASE);
    assert_eq!(texts, ["phone removed from lan: not seen for 30 days"]);
    assert_eq!(names(&state), ["plug"]);
    assert_eq!(std::fs::read_to_string(seen_path(&state)).unwrap(), "");
}

#[test]
fn a_group_with_remove_after_days_90_removes_after_90_not_30() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1

[[group]]
name = "iot"
vlan = 20
remove_after_days = 90
"#,
        r#"[[device]]
name = "plug"
mac = "aa:bb:cc:dd:ee:02"
group = "iot"
"#,
    );
    let observation = observation(&[]);
    seen_file(&state, &format!("aa:bb:cc:dd:ee:02 {}\n", BASE - 31 * DAY));
    let texts = take_in(&state, &[&observation], true, BASE);
    assert!(texts.is_empty(), "{texts:?}");
    assert_eq!(names(&state), ["plug"]);
    seen_file(&state, &format!("aa:bb:cc:dd:ee:02 {}\n", BASE - 91 * DAY));
    let texts = take_in(&state, &[&observation], true, BASE);
    assert_eq!(texts, ["plug removed from iot: not seen for 90 days"]);
    let remaining = names(&state);
    assert!(remaining.is_empty(), "{remaining:?}");
}

#[test]
fn remove_after_days_0_keeps_the_device_in_the_default_group() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1
remove_after_days = 0
"#,
        r#"[[device]]
name = "phone"
mac = "aa:bb:cc:dd:ee:01"
group = "lan"
"#,
    );
    seen_file(&state, &format!("aa:bb:cc:dd:ee:01 {}\n", BASE - 400 * DAY));
    let observation = observation(&[]);
    let texts = take_in(&state, &[&observation], true, BASE);
    assert!(texts.is_empty(), "{texts:?}");
    assert_eq!(names(&state), ["phone"]);
    assert_eq!(std::fs::read_to_string(seen_path(&state)).unwrap(), "");
}

#[test]
fn a_device_override_beats_the_group() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1

[[group]]
name = "iot"
vlan = 20
missing_after_days = 10
remove_after_days = 90
"#,
        r#"[[device]]
name = "plug"
mac = "aa:bb:cc:dd:ee:02"
group = "iot"

[[device]]
name = "socket"
mac = "aa:bb:cc:dd:ee:03"
group = "iot"
remove_after_days = 5

[[device]]
name = "sensor"
mac = "aa:bb:cc:dd:ee:04"
group = "iot"
missing_after_days = 2
"#,
    );
    seen_file(
        &state,
        &format!(
            "aa:bb:cc:dd:ee:02 {}\naa:bb:cc:dd:ee:03 {}\naa:bb:cc:dd:ee:04 {}\n",
            BASE - 6 * DAY,
            BASE - 6 * DAY,
            BASE - 6 * DAY
        ),
    );
    let observation = observation(&[]);
    let texts = take_in(&state, &[&observation], true, BASE);
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(
        texts.contains(&"socket removed from iot: not seen for 5 days".to_owned()),
        "{texts:?}"
    );
    assert!(
        texts.contains(&"sensor in iot is missing: not seen for 2 days".to_owned()),
        "{texts:?}"
    );
    assert_eq!(names(&state), ["plug", "sensor"]);
}

#[test]
fn a_device_is_shown_missing_after_its_days_and_only_once() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1
missing_after_days = 7
"#,
        r#"[[device]]
name = "phone"
mac = "aa:bb:cc:dd:ee:01"
group = "lan"
"#,
    );
    seen_file(&state, &format!("aa:bb:cc:dd:ee:01 {}\n", BASE - 8 * DAY));
    let observation = observation(&[]);
    let texts = take_in(&state, &[&observation], true, BASE);
    assert_eq!(texts, ["phone in lan is missing: not seen for 7 days"]);
    assert_eq!(names(&state), ["phone"]);
    assert_eq!(missing(&state), HashSet::from(["aa:bb:cc:dd:ee:01".to_owned()]));
    let texts = take_in(&state, &[&observation], true, BASE + DAY);
    assert!(texts.is_empty(), "{texts:?}");
    assert_eq!(names(&state), ["phone"]);
    assert_eq!(missing(&state), HashSet::from(["aa:bb:cc:dd:ee:01".to_owned()]));
}

#[test]
fn a_missing_device_that_is_seen_again_is_back() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1
missing_after_days = 7
"#,
        r#"[[device]]
name = "phone"
mac = "aa:bb:cc:dd:ee:01"
group = "lan"
"#,
    );
    seen_file(&state, &format!("aa:bb:cc:dd:ee:01 {}\n", BASE - 8 * DAY));
    let absent = observation(&[]);
    let texts = take_in(&state, &[&absent], true, BASE);
    assert_eq!(texts, ["phone in lan is missing: not seen for 7 days"]);
    let present = observation(&["aa:bb:cc:dd:ee:01"]);
    let texts = take_in(&state, &[&present], false, BASE + DAY);
    assert_eq!(texts, ["phone in lan is back"]);
    let macs = missing(&state);
    assert!(macs.is_empty(), "{macs:?}");
    assert_eq!(names(&state), ["phone"]);
}

#[test]
fn an_incomplete_scan_neither_marks_nor_removes() {
    let directory = tempfile::tempdir().unwrap();
    let state = app(
        directory.path(),
        r#"default_group = "lan"
[[group]]
name = "lan"
vlan = 1
missing_after_days = 7
"#,
        r#"[[device]]
name = "phone"
mac = "aa:bb:cc:dd:ee:01"
group = "lan"

[[device]]
name = "plug"
mac = "aa:bb:cc:dd:ee:02"
group = "lan"
"#,
    );
    seen_file(
        &state,
        &format!(
            "aa:bb:cc:dd:ee:01 {}\naa:bb:cc:dd:ee:02 {}\n",
            BASE - 8 * DAY,
            BASE - 31 * DAY
        ),
    );
    let observation = observation(&[]);
    let texts = take_in(&state, &[&observation], false, BASE);
    assert!(texts.is_empty(), "{texts:?}");
    assert_eq!(names(&state), ["phone", "plug"]);
    let macs = missing(&state);
    assert!(macs.is_empty(), "{macs:?}");
}

#[test]
fn last_seen_lines_survive_a_round_trip() {
    let data = tempfile::tempdir().unwrap();
    let path = data.path().join("last-seen");
    let seen = HashMap::from([
        (
            "aa:bb:cc:dd:ee:01".to_owned(),
            Seen {
                at: 5,
                missing: false,
            },
        ),
        ("aa:bb:cc:dd:ee:02".to_owned(), Seen { at: 7, missing: true }),
    ]);
    write_seen(&path, &seen);
    assert_eq!(read_seen(&path), seen);
    std::fs::write(
        &path,
        "broken\naa:bb:cc:dd:ee:03 x\naa:bb:cc:dd:ee:04 9 extra\naa:bb:cc:dd:ee:05 9\n",
    )
    .unwrap();
    assert_eq!(
        read_seen(&path),
        HashMap::from([(
            "aa:bb:cc:dd:ee:05".to_owned(),
            Seen {
                at: 9,
                missing: false
            }
        )])
    );
}
