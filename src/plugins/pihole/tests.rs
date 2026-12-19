//! Unit tests of `plugins/pihole`.

#![allow(clippy::unwrap_used)]

use axum::Json;
use axum::extract::{OriginalUri, State};
use axum::http::StatusCode;

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

use super::*;
use crate::devices::Interface;

const FINGERPRINT: &str =
    "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

fn device(name: &str, group: &str, ip: Option<[u8; 4]>) -> Interface {
    Interface {
        name: name.to_owned(),
        mac: format!("00:00:00:00:00:{:02x}", name.len()),
        group: group.to_owned(),
        ip: ip.map(Ipv4Addr::from),
        ..Default::default()
    }
}

fn entry(client: &str, comment: &str, groups: &[u64]) -> ClientEntry {
    ClientEntry {
        client: client.to_owned(),
        comment: comment.to_owned(),
        groups: groups.to_vec(),
    }
}

fn state(groups: &[(&str, u64)], clients: Vec<ClientEntry>, hosts: &[&str]) -> PiHoleState {
    PiHoleState {
        groups: groups
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect(),
        clients,
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
    }
}

fn details(plan: &ClientPlan) -> Vec<String> {
    plan.changes
        .iter()
        .map(|change| change.operation.detail())
        .collect()
}

#[test]
fn groups_and_clients_are_added_for_devices_with_an_address() {
    let devices = DeviceList {
        interfaces: vec![
            device("tv", "iot", Some([192, 0, 2, 20])),
            device("plug", "iot", Some([192, 0, 2, 21])),
            device("phone", "guest", None),
        ],
    };
    let plan = plan(&devices, &state(&[("Default", 0)], Vec::new(), &[]), false);
    assert_eq!(
        details(&plan),
        [
            r#"POST /api/groups {"comment":"lanlord group","enabled":true,"name":"iot"}"#,
            r#"POST /api/clients {"client":"192.0.2.20","comment":"lanlord: tv","groups":["Default","iot"]}"#,
            r#"POST /api/clients {"client":"192.0.2.21","comment":"lanlord: plug","groups":["Default","iot"]}"#,
        ]
    );
    assert_eq!(plan.changes[1].description, "tv: client 192.0.2.20 in iot");
}

#[test]
fn own_clients_follow_the_device_and_others_are_left_alone() {
    let devices = DeviceList {
        interfaces: vec![
            device("tv", "lan", Some([192, 0, 2, 20])),
            device("nas", "lan", Some([192, 0, 2, 2])),
            device("same", "lan", Some([192, 0, 2, 3])),
        ],
    };
    let pihole = state(
        &[("Default", 0), ("lan", 1), ("iot", 2)],
        vec![
            entry("192.0.2.20", "lanlord: tv", &[0, 2]),
            entry("192.0.2.2", "my server", &[0]),
            entry("192.0.2.3", "lanlord: same", &[1, 0]),
            entry("192.0.2.99", "lanlord: old", &[0, 1]),
            entry("192.0.2.98", "kept", &[0]),
        ],
        &[],
    );
    let plan = plan(&devices, &pihole, false);
    assert_eq!(
        details(&plan),
        [
            r#"PUT /api/clients/192.0.2.20 {"comment":"lanlord: tv","groups":["Default","lan"]}"#,
            "DELETE /api/clients/192.0.2.99",
        ]
    );
    assert_eq!(
        plan.changes[1].description,
        "Remove client 192.0.2.99 (old): no device with this address"
    );
    assert_eq!(
        plan.notes,
        ["nas is left out: Pi-hole already has client 192.0.2.2, not added by lanlord"]
    );
}

#[test]
fn the_dns_records_come_from_the_config_of_pihole() {
    let answer = json!({ "config": { "dns": { "hosts": ["192.0.2.20   Printer", "192.0.2.5\tnas"] } } });
    assert_eq!(
        parse_hosts(&answer),
        ["192.0.2.20 Printer", "192.0.2.5 nas"].map(str::to_owned)
    );
    for wrong in [
        json!({}),
        json!({ "config": {} }),
        json!({ "config": { "dns": {} } }),
        json!({ "config": { "dns": { "hosts": "no" } } }),
        json!({ "config": { "dns": { "hosts": [42] } } }),
    ] {
        assert_eq!(parse_hosts(&wrong), Vec::<String>::new(), "{wrong}");
    }
}

#[test]
fn missing_dns_records_are_added_and_present_ones_are_kept() {
    let devices = DeviceList {
        interfaces: vec![
            device("tv", "iot", Some([192, 0, 2, 20])),
            device("Printer", "iot", Some([192, 0, 2, 30])),
            device("phone", "guest", None),
        ],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![
            entry("192.0.2.20", "lanlord: tv", &[0, 1]),
            entry("192.0.2.30", "lanlord: Printer", &[0, 1]),
        ],
        &["192.0.2.20 tv"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(details(&plan), ["PUT /api/config/dns/hosts/192.0.2.30%20printer"]);
    assert_eq!(
        plan.changes[0].description,
        "Printer: DNS record 192.0.2.30 printer"
    );
    assert_eq!(plan.notes, Vec::<String>::new());
}

#[test]
fn owned_dns_records_that_no_device_needs_are_removed() {
    let devices = DeviceList {
        interfaces: vec![device("tv", "iot", Some([192, 0, 2, 20]))],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![
            entry("192.0.2.20", "lanlord: tv", &[0, 1]),
            entry("192.0.2.99", "lanlord: old", &[0]),
        ],
        &["192.0.2.20 tv", "192.0.2.99 old"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(
        details(&plan),
        [
            "DELETE /api/clients/192.0.2.99",
            "DELETE /api/config/dns/hosts/192.0.2.99%20old"
        ]
    );
    assert_eq!(
        plan.changes[1].description,
        "Remove DNS record 192.0.2.99 old: no device with this name and address"
    );
}

#[test]
fn records_are_matched_and_deleted_with_their_case_unchanged() {
    let devices = DeviceList {
        interfaces: vec![device("tv", "iot", Some([192, 0, 2, 20]))],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![
            entry("192.0.2.20", "lanlord: tv", &[0, 1]),
            entry("192.0.2.99", "lanlord: old", &[0]),
        ],
        &["192.0.2.20 TV", "192.0.2.99 Old"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(
        details(&plan),
        [
            "DELETE /api/clients/192.0.2.99",
            "DELETE /api/config/dns/hosts/192.0.2.99%20Old"
        ]
    );
    assert_eq!(plan.notes, Vec::<String>::new());
}

#[test]
fn a_renamed_device_gets_its_new_record_and_loses_the_old_one() {
    let devices = DeviceList {
        interfaces: vec![device("tv", "iot", Some([192, 0, 2, 20]))],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![entry("192.0.2.20", "lanlord: tv", &[0, 1])],
        &["192.0.2.20 television"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(
        details(&plan),
        [
            "PUT /api/config/dns/hosts/192.0.2.20%20tv",
            "DELETE /api/config/dns/hosts/192.0.2.20%20television"
        ]
    );
}

#[test]
fn a_moved_device_gets_its_new_record_and_loses_the_old_one() {
    let devices = DeviceList {
        interfaces: vec![device("tv", "iot", Some([192, 0, 2, 21]))],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![
            entry("192.0.2.20", "lanlord: tv", &[0, 1]),
            entry("192.0.2.21", "lanlord: tv", &[0, 1]),
        ],
        &["192.0.2.20 tv"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(
        details(&plan),
        [
            "DELETE /api/clients/192.0.2.20",
            "PUT /api/config/dns/hosts/192.0.2.21%20tv",
            "DELETE /api/config/dns/hosts/192.0.2.20%20tv"
        ]
    );
    assert_eq!(plan.notes, Vec::<String>::new());
}

#[test]
fn a_name_pi_hole_resolves_to_a_foreign_address_is_left_alone() {
    let devices = DeviceList {
        interfaces: vec![device("printer", "iot", Some([192, 0, 2, 20]))],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![entry("192.0.2.20", "lanlord: printer", &[0, 1])],
        &["192.0.2.77 printer"],
    );
    let plan = plan(&devices, &pihole, true);
    assert_eq!(details(&plan), Vec::<String>::new());
    assert_eq!(
        plan.notes,
        ["printer: Pi-hole already resolves it to 192.0.2.77, not added by lanlord"]
    );
}

#[test]
fn dns_records_are_ignored_when_the_switch_is_off() {
    let devices = DeviceList {
        interfaces: vec![
            device("printer", "iot", Some([192, 0, 2, 20])),
            device("scanner", "iot", Some([192, 0, 2, 30])),
        ],
    };
    let pihole = state(
        &[("Default", 0), ("iot", 1)],
        vec![
            entry("192.0.2.20", "lanlord: printer", &[0, 1]),
            entry("192.0.2.30", "lanlord: scanner", &[0, 1]),
        ],
        &["192.0.2.77 printer"],
    );
    let off = plan(&devices, &pihole, false);
    assert_eq!(details(&off), Vec::<String>::new());
    assert_eq!(off.notes, Vec::<String>::new());
    let on = plan(&devices, &pihole, true);
    assert_eq!(details(&on), ["PUT /api/config/dns/hosts/192.0.2.30%20scanner"]);
    assert_eq!(on.notes.len(), 1);
}

#[test]
fn group_ids_are_looked_up_by_name() {
    let groups: HashMap<String, u64> = [("iot".to_owned(), 4)].into();
    assert_eq!(
        group_ids(&["Default".to_owned(), "iot".to_owned()], &groups),
        Ok(vec![0, 4])
    );
    assert_eq!(group_ids(&["guest".to_owned()], &groups), Err("guest".to_owned()));
    assert_eq!(
        group_names(&[0, 4, 9], &groups),
        ["#0", "#9", "iot"].map(str::to_owned).into()
    );
}

#[test]
fn the_network_table_reports_devices_with_a_real_mac() {
    let devices = json!({ "devices": [
            { "hwaddr": "AA:BB:CC:00:00:01", "ips": [{ "ip": "192.0.2.10", "name": "phone.lan" }] },
            { "hwaddr": "ip-192.0.2.50", "ips": [{ "ip": "192.0.2.50", "name": "" }] },
            { "hwaddr": "aa:bb:cc:00:00:02", "ips": [] }
        ] });
    let observation = observation(&devices);
    assert_eq!(observation.assigned, None);
    assert_eq!(observation.present.len(), 2);
    assert_eq!(observation.present[0].hostname, "phone.lan");
    assert_eq!(observation.present[0].ip, Some(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(observation.present[1].ip, None);
}

/// A Pi-hole like v6: one app password, sessions that must be ended, groups get ids on creation.
/// A new random password for each test, so no password is in the code.
fn random_password() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes.iter().fold(String::new(), |mut hex, byte| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

#[derive(Default)]
struct Fake {
    password: String,
    groups: Vec<(String, u64)>,
    clients: Vec<Value>,
    hosts: Vec<String>,
    sessions: usize,
    calls: Vec<String>,
    dns_calls: Vec<String>,
    refuse_clients: bool,
    refuse_hosts: bool,
}

type Shared = Arc<Mutex<Fake>>;

async fn dns_hosts_get(State(fake): State<Shared>, uri: OriginalUri) -> (StatusCode, Json<Value>) {
    let mut fake = fake.lock().unwrap();
    fake.dns_calls.push(format!("GET {}", uri.path()));
    (
        StatusCode::OK,
        Json(json!({ "config": { "dns": { "hosts": fake.hosts.clone() } } })),
    )
}

/// The record is the last path segment with `%20` sequences turned back into spaces.
fn dns_record(uri: &OriginalUri) -> String {
    uri.path()
        .rsplit_once('/')
        .map_or("", |(_, last)| last)
        .replace("%20", " ")
}

async fn dns_hosts_put(State(fake): State<Shared>, uri: OriginalUri) -> (StatusCode, Json<Value>) {
    let record = dns_record(&uri);
    let mut fake = fake.lock().unwrap();
    if fake.refuse_hosts {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": { "message": "Invalid host" } })),
        );
    }
    fake.hosts.retain(|host| host != &record);
    fake.hosts.push(record);
    fake.dns_calls.push(format!("PUT {}", uri.path()));
    (StatusCode::NO_CONTENT, Json(json!({})))
}

async fn dns_hosts_delete(State(fake): State<Shared>, uri: OriginalUri) -> StatusCode {
    let record = dns_record(&uri);
    let mut fake = fake.lock().unwrap();
    fake.hosts.retain(|host| host != &record);
    fake.dns_calls.push(format!("DELETE {}", uri.path()));
    StatusCode::NO_CONTENT
}

async fn fake_pihole(fake: Fake) -> (String, Arc<Mutex<Fake>>) {
    use axum::extract::{Path as UrlPath, State};
    use axum::http::{HeaderMap, StatusCode as Status};
    use axum::routing::{delete, get, post, put};
    use axum::{Json, Router};

    fn authorized(headers: &HeaderMap) -> bool {
        headers.get("x-ftl-sid").is_some_and(|sid| sid == "sid-1")
    }
    let unauthorized = || {
        (
            Status::UNAUTHORIZED,
            Json(json!({ "error": { "message": "Unauthorized" } })),
        )
    };

    let shared = Arc::new(Mutex::new(fake));
    let router = Router::new()
            .route(
                "/api/auth",
                post(|State(fake): State<Shared>, Json(body): Json<Value>| async move {
                    let expected = fake.lock().unwrap().password.clone();
                    if body["password"] != expected.as_str() {
                        let refused = json!({ "session": { "valid": false, "message": "password incorrect" } });
                        return (Status::UNAUTHORIZED, Json(refused));
                    }
                    fake.lock().unwrap().sessions += 1;
                    (Status::OK, Json(json!({ "session": { "valid": true, "sid": "sid-1" } })))
                })
                .delete(|State(fake): State<Shared>| async move {
                    fake.lock().unwrap().sessions -= 1;
                    Status::NO_CONTENT
                }),
            )
            .route(
                "/api/groups",
                get(move |State(fake): State<Shared>, headers: HeaderMap| async move {
                    if !authorized(&headers) {
                        return unauthorized();
                    }
                    let groups: Vec<Value> = fake
                        .lock()
                        .unwrap()
                        .groups
                        .iter()
                        .map(|(name, id)| json!({ "name": name, "id": id }))
                        .collect();
                    (Status::OK, Json(json!({ "groups": groups })))
                })
                .post(|State(fake): State<Shared>, Json(body): Json<Value>| async move {
                    let mut fake = fake.lock().unwrap();
                    let id = u64::try_from(fake.groups.len()).unwrap();
                    fake.groups.push((body["name"].as_str().unwrap().to_owned(), id));
                    fake.calls.push(format!("add group {}", body["name"]));
                    Status::CREATED
                }),
            )
            .route(
                "/api/clients",
                get(|State(fake): State<Shared>| async move {
                    Json(json!({ "clients": fake.lock().unwrap().clients }))
                })
                .post(|State(fake): State<Shared>, Json(body): Json<Value>| async move {
                    let mut fake = fake.lock().unwrap();
                    if fake.refuse_clients {
                        return (Status::BAD_REQUEST, Json(json!({ "error": { "message": "Invalid client" } })));
                    }
                    fake.calls.push(format!("add client {} {}", body["client"], body["groups"]));
                    fake.clients.push(body);
                    (Status::CREATED, Json(json!({})))
                }),
            )
            .route(
                "/api/clients/{client}",
                delete(|State(fake): State<Shared>, UrlPath(client): UrlPath<String>| async move {
                    let mut fake = fake.lock().unwrap();
                    fake.clients.retain(|entry| entry["client"] != client.as_str());
                    fake.calls.push(format!("delete client {client}"));
                    Status::NO_CONTENT
                }),
            )
            .route("/api/config/dns/hosts", get(dns_hosts_get))
            .route("/api/config/dns/hosts/{record}", put(dns_hosts_put).delete(dns_hosts_delete))
            .route(
                "/api/network/devices",
                get(|| async { Json(json!({ "devices": [{ "hwaddr": "aa:bb:cc:00:00:01", "ips": [{ "ip": "192.0.2.10", "name": "phone" }] }] })) }),
            )
            .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    (format!("http://127.0.0.1:{}", address.port()), shared)
}

fn plugin(url: &str, data: &Path, password: &str) -> PiHole {
    plugin_with(url, data, password, "")
}

fn plugin_with(url: &str, data: &Path, password: &str, extra: &str) -> PiHole {
    let path = data.join("pihole.password");
    std::fs::write(&path, password).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let table: toml::Table = toml::from_str(&format!(
        "url = \"{url}\"\npassword_file = \"pihole.password\"\ncertificate = \"{FINGERPRINT}\"\n{extra}"
    ))
    .unwrap();
    PiHole::new("pihole".to_owned(), table, data).unwrap()
}

fn devices() -> DeviceList {
    DeviceList {
        interfaces: vec![device("tv", "iot", Some([192, 0, 2, 20]))],
    }
}

fn dns_devices() -> DeviceList {
    DeviceList {
        interfaces: vec![device("printer", "iot", Some([192, 0, 2, 20]))],
    }
}

fn with_old_client(password: &str) -> Fake {
    Fake {
        password: password.to_owned(),
        groups: vec![("Default".to_owned(), 0)],
        clients: vec![json!({ "client": "192.0.2.99", "comment": "lanlord: old", "groups": [0] })],
        ..Fake::default()
    }
}

#[tokio::test]
async fn applies_groups_then_clients_and_always_logs_out() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let (url, fake) = fake_pihole(with_old_client(&password)).await;
    let pihole = plugin(&url, data.path(), &format!("{password}\n"));
    assert!(pihole.is_target());
    assert_eq!(pihole.kind(), "pihole");

    let preview = pihole.plan(devices().into()).await.unwrap().unwrap();
    assert_eq!(preview.steps.len(), 3);
    let applied = pihole.apply(devices().into(), preview.digest()).await.unwrap();
    assert_eq!(applied.len(), 3);
    {
        let fake = fake.lock().unwrap();
        assert_eq!(
            fake.calls,
            [
                r#"add group "iot""#,
                r#"add client "192.0.2.20" [0,1]"#,
                "delete client 192.0.2.99"
            ]
        );
        assert_eq!(fake.sessions, 0, "every session is ended");
    }
    assert_eq!(pihole.plan(devices().into()).await.unwrap().unwrap().steps, []);

    assert_eq!(
        pihole.observe().await.unwrap(),
        Observation::default(),
        "devices are only reported when switched on"
    );
    let reporting = plugin_with(&url, data.path(), &password, "report_devices = true\n");
    let seen = reporting.observe().await.unwrap().present;
    assert_eq!(seen[0].hostname, "phone");
    assert_eq!(fake.lock().unwrap().sessions, 0);
}

#[tokio::test]
async fn stale_previews_wrong_passwords_and_refusals_are_reported() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let (url, fake) = fake_pihole(with_old_client(&password)).await;
    let pihole = plugin(&url, data.path(), &password);
    let error = pihole
        .apply(devices().into(), "stale".to_owned())
        .await
        .unwrap_err();
    assert!(error.contains("changed since the preview"), "{error}");
    assert_eq!(fake.lock().unwrap().calls, Vec::<String>::new());

    let other = tempfile::tempdir().unwrap();
    let wrong = plugin(&url, other.path(), &random_password());
    let error = wrong.plan(devices().into()).await.unwrap_err();
    assert!(
        error.contains("HTTP 401: password incorrect, check the app password"),
        "{error}"
    );

    fake.lock().unwrap().refuse_clients = true;
    let digest = pihole.plan(devices().into()).await.unwrap().unwrap().digest();
    let error = pihole.apply(devices().into(), digest).await.unwrap_err();
    assert!(error.contains("HTTP 400: Invalid client"), "{error}");
    assert!(
        error.contains("made before: Add the Pi-hole group iot"),
        "{error}"
    );
    assert_eq!(fake.lock().unwrap().sessions, 0);
}

#[tokio::test]
async fn dns_hosts_are_not_read_when_the_switch_is_off() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let (url, fake) = fake_pihole(with_old_client(&password)).await;
    let pihole = plugin(&url, data.path(), &password);
    let preview = pihole.plan(dns_devices().into()).await.unwrap().unwrap();
    assert_eq!(preview.steps.len(), 3);
    assert!(
        fake.lock().unwrap().dns_calls.is_empty(),
        "config/dns/hosts is not requested when the switch is off"
    );
}

#[tokio::test]
async fn the_preview_shows_the_dns_record_step_when_the_switch_is_on() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let (url, fake) = fake_pihole(Fake {
        password: password.clone(),
        ..Fake::default()
    })
    .await;
    let pihole = plugin_with(&url, data.path(), &password, "dns_records = true\n");
    let preview = pihole.plan(dns_devices().into()).await.unwrap().unwrap();
    assert_eq!(preview.steps.len(), 3);
    let last = preview.steps.last().unwrap();
    assert_eq!(last.description, "printer: DNS record 192.0.2.20 printer");
    assert_eq!(last.details, ["PUT /api/config/dns/hosts/192.0.2.20%20printer"]);
    assert_eq!(fake.lock().unwrap().dns_calls, ["GET /api/config/dns/hosts"]);
}

#[tokio::test]
async fn apply_writes_the_dns_records_and_removes_stale_owned_ones() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let mut fake = with_old_client(&password);
    fake.hosts.push("192.0.2.99 old".to_owned());
    let (url, shared) = fake_pihole(fake).await;
    let pihole = plugin_with(&url, data.path(), &password, "dns_records = true\n");

    let preview = pihole.plan(dns_devices().into()).await.unwrap().unwrap();
    assert_eq!(preview.steps.len(), 5);
    let applied = pihole
        .apply(dns_devices().into(), preview.digest())
        .await
        .unwrap();
    assert_eq!(applied.len(), 5);
    {
        let fake = shared.lock().unwrap();
        assert_eq!(fake.hosts, ["192.0.2.20 printer"]);
        let writes: Vec<&str> = fake
            .dns_calls
            .iter()
            .map(String::as_str)
            .filter(|call| !call.starts_with("GET "))
            .collect();
        assert_eq!(
            writes,
            [
                "PUT /api/config/dns/hosts/192.0.2.20%20printer",
                "DELETE /api/config/dns/hosts/192.0.2.99%20old",
            ]
        );
    }
}

#[tokio::test]
async fn a_refused_dns_record_stops_the_apply_with_what_was_made() {
    let data = tempfile::tempdir().unwrap();
    let password = random_password();
    let (url, shared) = fake_pihole(Fake {
        password: password.clone(),
        refuse_hosts: true,
        ..Fake::default()
    })
    .await;
    let pihole = plugin_with(&url, data.path(), &password, "dns_records = true\n");
    let digest = pihole.plan(dns_devices().into()).await.unwrap().unwrap().digest();
    let error = pihole.apply(dns_devices().into(), digest).await.unwrap_err();
    assert!(
        error.contains("PUT /api/config/dns/hosts/192.0.2.20%20printer: HTTP 400"),
        "{error}"
    );
    assert!(
        error.contains("made before: Add the Pi-hole group iot"),
        "{error}"
    );
    assert_eq!(shared.lock().unwrap().sessions, 0);
}

#[test]
fn plain_http_is_only_allowed_to_the_own_host() {
    let data = Path::new("/data");
    for (url, allowed) in [
        ("https://pi.hole", true),
        ("http://pi.hole", false),
        ("http://127.0.0.1:8080", true),
    ] {
        let table: toml::Table = toml::from_str(&format!(
            "url = \"{url}\"\npassword_file = \"pihole.password\"\ncertificate = \"{FINGERPRINT}\"\n"
        ))
        .unwrap();
        assert_eq!(
            PiHole::new("pihole".to_owned(), table, data).is_ok(),
            allowed,
            "{url}"
        );
    }
}
