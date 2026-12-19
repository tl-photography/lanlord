//! Adding and changing devices through the forms.

#![allow(clippy::unwrap_used)]

mod common;

use common::app;
use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

const DEVICES: &str = r#"
[[device]]
name = "alpha"
mac = "00:00:00:00:00:01"
group = "iot"
note = "say \"hi\""

[[device]]
name = "beta"
mac = "00:00:00:00:00:02"
group = "lan"
"#;

fn data() -> TempDir {
    let data = tempfile::tempdir().unwrap();
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/groups.toml");
    std::fs::copy(example, data.path().join("groups.toml")).unwrap();
    std::fs::write(data.path().join("devices.toml"), DEVICES).unwrap();
    data
}

fn devices(data: &TempDir) -> String {
    std::fs::read_to_string(data.path().join("devices.toml")).unwrap()
}

async fn body(response: axum::response::Response) -> String {
    String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

/// A form post like a browser sends it from lanlord's own page.
async fn post(data: &TempDir, path: &str, form: &str) -> axum::response::Response {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(form.to_owned()))
        .unwrap();
    app(data).oneshot(request).await.unwrap()
}

async fn get(data: &TempDir, path: &str) -> axum::response::Response {
    app(data)
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn new_device_is_added() {
    let data = data();
    let response = post(
        &data,
        "/devices",
        "name=gamma&mac=AA-BB-CC-00-11-22&group=guest&ip=192.0.2.30&note=new",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/");
    let file = devices(&data);
    assert!(file.contains("name = \"gamma\""));
    assert!(file.contains("mac = \"aa:bb:cc:00:11:22\""), "MAC is normalized");
    assert!(file.contains("ip = \"192.0.2.30\""));
}

#[tokio::test]
async fn auto_picks_the_first_free_address_of_the_group() {
    let data = data();
    let groups = std::fs::read_to_string(data.path().join("groups.toml")).unwrap();
    let groups = groups.replace("label = \"IoT\"", "label = \"IoT\"\nsubnet = \"192.0.2.0/24\"");
    std::fs::write(data.path().join("groups.toml"), groups).unwrap();
    let response = post(
        &data,
        "/devices/alpha",
        "name=alpha&mac=00:00:00:00:00:01&group=iot&ip=192.0.2.2",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let response = post(
        &data,
        "/devices",
        "name=gamma&mac=00:00:00:00:00:03&group=iot&ip=Auto",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        devices(&data).contains("ip = \"192.0.2.3\""),
        "{}",
        devices(&data)
    );

    let response = post(
        &data,
        "/devices/alpha",
        "name=alpha&mac=00:00:00:00:00:01&group=iot&ip=auto",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        devices(&data).contains("ip = \"192.0.2.2\""),
        "a device keeps its own address"
    );

    let response = post(
        &data,
        "/devices",
        "name=delta&mac=00:00:00:00:00:04&group=lan&ip=auto",
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body(response).await.contains("No free address in group lan"));
    assert!(!devices(&data).contains("delta"));
}

#[tokio::test]
async fn device_can_move_and_be_renamed() {
    let data = data();
    let response = post(
        &data,
        "/devices/alpha",
        "name=alpha2&mac=00:00:00:00:00:01&group=lan",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let file = devices(&data);
    assert!(file.contains("name = \"alpha2\""));
    assert!(!file.contains("name = \"alpha\""));
    assert_eq!(file.matches("group = \"lan\"").count(), 2);
}

#[tokio::test]
async fn move_menu_changes_only_the_device_group() {
    let data = data();
    let response = post(&data, "/devices/alpha/move", "group=guest").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let list: lanlord::devices::DeviceList = toml::from_str(&devices(&data)).unwrap();
    let moved = list
        .interfaces
        .iter()
        .find(|device| device.name == "alpha")
        .unwrap();
    assert_eq!(moved.group, "guest");
    assert_eq!(moved.mac, "00:00:00:00:00:01");
    assert_eq!(moved.note, "say \"hi\"");
}

#[tokio::test]
async fn move_menu_rejects_unknown_groups_without_writing() {
    let data = data();
    let response = post(&data, "/devices/alpha/move", "group=unknown").await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(devices(&data), DEVICES);
}

#[tokio::test]
async fn invalid_input_shows_the_form_again_and_changes_nothing() {
    for (form, message) in [
        ("name=gamma&mac=nope&group=lan", "Invalid MAC address"),
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&ip=300.1.1.1",
            "Invalid IP address",
        ),
        ("name=beta&mac=00:00:00:00:00:03&group=lan", "duplicate name"),
        (
            "name=gamma&mac=00:00:00:00:00:02&group=lan",
            "duplicate MAC address",
        ),
        ("name=gam_ma&mac=00:00:00:00:00:03&group=lan", "invalid name"),
        ("name=gamma&mac=00:00:00:00:00:03&group=office", "unknown group"),
    ] {
        let data = data();
        let response = post(&data, "/devices", form).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{form}");
        let page = body(response).await;
        assert!(page.contains(message), "{form}: {page}");
        assert_eq!(devices(&data), DEVICES, "{form}");
    }
}

#[tokio::test]
async fn cross_site_posts_are_rejected() {
    let data = data();
    let request = Request::post("/devices/alpha")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from("name=alpha&mac=00:00:00:00:00:01&group=guest"))
        .unwrap();
    let response = app(&data).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(devices(&data), DEVICES);
}

#[tokio::test]
async fn edit_form_shows_the_device_escaped() {
    let data = data();
    let response = get(&data, "/devices/alpha").await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = body(response).await;
    assert!(page.contains(r#"value="alpha""#));
    assert!(!page.contains(r#"say "hi""#), "quotes in values are escaped");
    assert!(page.contains(r#"<option value="iot" selected>"#));
}

#[tokio::test]
async fn unknown_devices_are_not_found() {
    let data = data();
    assert_eq!(get(&data, "/devices/nope").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        post(&data, "/devices/nope/move", "group=guest").await.status(),
        StatusCode::NOT_FOUND
    );
    let response = post(
        &data,
        "/devices/nope",
        "name=nope&mac=00:00:00:00:00:09&group=lan",
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(devices(&data), DEVICES);
}

#[tokio::test]
async fn new_form_uses_the_default_group() {
    let data = data();
    let page = body(get(&data, "/devices/new").await).await;
    assert!(page.contains(r#"<option value="guest" selected>"#));
}

#[tokio::test]
async fn prune_days_are_saved_and_shown() {
    let data = data();
    let response = post(
        &data,
        "/devices/alpha",
        "name=alpha&mac=00:00:00:00:00:01&group=iot&missing_after_days=7&remove_after_days=30",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let file = devices(&data);
    assert!(file.contains("missing_after_days = 7"), "{file}");
    assert!(file.contains("remove_after_days = 30"), "{file}");
    let page = body(get(&data, "/devices/alpha").await).await;
    assert!(page.contains(r#"name="missing_after_days" value="7""#), "{page}");
    assert!(page.contains(r#"name="remove_after_days" value="30""#), "{page}");
}

#[tokio::test]
async fn empty_days_fields_clear_the_override() {
    let data = data();
    std::fs::write(
        data.path().join("devices.toml"),
        format!(
            "{DEVICES}\n\n[[device]]\nname = \"gamma\"\nmac = \"00:00:00:00:00:03\"\ngroup = \"lan\"\nmissing_after_days = 7\nremove_after_days = 30\n"
        ),
    )
    .unwrap();
    let response = post(
        &data,
        "/devices/gamma",
        "name=gamma&mac=00:00:00:00:00:03&group=lan&missing_after_days=&remove_after_days=",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let file = devices(&data);
    assert!(!file.contains("missing_after_days"), "{file}");
    assert!(!file.contains("remove_after_days"), "{file}");
    let page = body(get(&data, "/devices/gamma").await).await;
    assert!(page.contains(r#"name="missing_after_days" value=""#), "{page}");
}

#[tokio::test]
async fn bad_days_input_and_wrong_order_are_refused() {
    for (form, message) in [
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&missing_after_days=soon",
            "Missing after: a number of days, 0 to 3650",
        ),
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&remove_after_days=-1",
            "Removed after: a number of days, 0 to 3650",
        ),
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&missing_after_days=3651",
            "Missing after: a number of days, 0 to 3650",
        ),
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&missing_after_days=30&remove_after_days=10",
            "Missing after must be smaller than Removed after",
        ),
        (
            "name=gamma&mac=00:00:00:00:00:03&group=lan&missing_after_days=10&remove_after_days=10",
            "Missing after must be smaller than Removed after",
        ),
    ] {
        let data = data();
        let response = post(&data, "/devices", form).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{form}");
        let page = body(response).await;
        assert!(page.contains(message), "{form}: {page}");
        assert_eq!(devices(&data), DEVICES, "{form}");
    }
}

#[tokio::test]
async fn every_interface_of_a_device_gets_the_days() {
    let data = data();
    std::fs::write(
        data.path().join("devices.toml"),
        r#"[[device]]
name = "pad"
group = "lan"

[[device.interface]]
name = "pad-wifi"
mac = "00:00:00:00:00:11"

[[device.interface]]
name = "pad-cable"
mac = "00:00:00:00:00:12"
"#,
    )
    .unwrap();
    let response = post(
        &data,
        "/devices/pad-wifi",
        "name=pad-wifi&mac=00:00:00:00:00:11&group=lan&machine=pad&missing_after_days=7&remove_after_days=30",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let list: lanlord::devices::DeviceList = toml::from_str(&devices(&data)).unwrap();
    for name in ["pad-wifi", "pad-cable"] {
        let device = list.interfaces.iter().find(|device| device.name == name).unwrap();
        assert_eq!(device.missing_after_days, Some(7), "{name}");
        assert_eq!(device.remove_after_days, Some(30), "{name}");
    }
}
