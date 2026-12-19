use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;

/// One row of the fake agent.
fn answer(id: u32, oid: &[u32], value: &[u8]) -> Vec<u8> {
    let binding = tlv(TAG_SEQUENCE, &[encode_oid(oid), value.to_vec()].concat());
    let bindings = tlv(TAG_SEQUENCE, &binding);
    let pdu = tlv(
        TAG_RESPONSE,
        &[integer(id), integer(0), integer(0), bindings].concat(),
    );
    tlv(
        TAG_SEQUENCE,
        &[integer(VERSION_2C), tlv(TAG_OCTET_STRING, b"secret"), pdu].concat(),
    )
}

/// The request id and OID of a request.
fn parse_request(bytes: &[u8]) -> (u32, Vec<u32>) {
    let (message, _) = expect(TAG_SEQUENCE, bytes).unwrap();
    let (_, rest) = expect(TAG_INTEGER, message).unwrap();
    let (community, rest) = expect(TAG_OCTET_STRING, rest).unwrap();
    assert_eq!(community, b"secret");
    let (pdu, _) = expect(TAG_GET_NEXT, rest).unwrap();
    let (id, rest) = expect(TAG_INTEGER, pdu).unwrap();
    let (_, rest) = expect(TAG_INTEGER, rest).unwrap();
    let (_, rest) = expect(TAG_INTEGER, rest).unwrap();
    let (bindings, _) = expect(TAG_SEQUENCE, rest).unwrap();
    let (binding, _) = expect(TAG_SEQUENCE, bindings).unwrap();
    let (oid, _) = expect(TAG_OID, binding).unwrap();
    (decode_number(id), decode_oid(oid).unwrap())
}

/// Answers GETNEXT from `rows`, until the socket is dropped with the test.
async fn agent(rows: BTreeMap<Vec<u32>, Vec<u8>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
            let (id, oid) = parse_request(&buffer[..size]);
            let reply = match rows
                .range((std::ops::Bound::Excluded(oid.clone()), std::ops::Bound::Unbounded))
                .next()
            {
                Some((next, value)) => answer(id, next, value),
                None => answer(id, &oid, &tlv(TAG_END_OF_MIB, &[])),
            };
            socket.send_to(&reply, from).await.unwrap();
        }
    });
    address
}

fn row(table: &[u32], index: &[u32]) -> Vec<u32> {
    [table, index].concat()
}

fn plugin(host: &str, data: &Path) -> Snmp {
    let path = data.join("switch.community");
    fs::write(&path, "secret\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut table = toml::Table::new();
    table.insert("host".to_owned(), toml::Value::String(host.to_owned()));
    table.insert(
        "community_file".to_owned(),
        toml::Value::String("switch.community".to_owned()),
    );
    Snmp::new("switch".to_owned(), table, data).unwrap()
}

#[test]
fn messages_survive_encoding() {
    for number in [0, 1, 127, 128, 255, 256, 70_000, u32::MAX] {
        let encoded = integer(number);
        let (content, _) = expect(TAG_INTEGER, &encoded).unwrap();
        assert_eq!(decode_number(content), number);
    }
    let oid = [1, 3, 6, 1, 2, 1, 17, 200, 70_000];
    let encoded = encode_oid(&oid);
    let (content, _) = expect(TAG_OID, &encoded).unwrap();
    assert_eq!(decode_oid(content).unwrap(), oid);
    let long = vec![7; 300];
    let encoded = tlv(TAG_OCTET_STRING, &long);
    let (content, rest) = expect(TAG_OCTET_STRING, &encoded).unwrap();
    assert_eq!(content, long);
    assert_eq!(rest.len(), 0);
}

#[test]
fn a_broken_answer_is_refused() {
    assert!(response(&[]).is_none());
    assert!(response(&[0x30, 0x84, 1]).is_none());
    assert!(response(&tlv(TAG_SEQUENCE, &[1, 2, 3])).is_none());
}

#[tokio::test]
async fn a_port_with_one_device_reports_its_vlan() {
    let mut rows = BTreeMap::new();
    // VLAN 1, then the MAC address. Port 0 is the switch itself, port 3 leads to several devices.
    rows.insert(row(VLAN_FDB, &[1, 170, 187, 204, 0, 0, 1]), integer(2));
    rows.insert(row(VLAN_FDB, &[1, 170, 187, 204, 0, 0, 2]), integer(3));
    rows.insert(row(VLAN_FDB, &[20, 170, 187, 204, 0, 0, 3]), integer(3));
    rows.insert(row(VLAN_FDB, &[1, 170, 187, 204, 0, 0, 4]), integer(0));
    rows.insert(row(PORT_VLAN, &[2]), integer(20));
    rows.insert(row(PORT_VLAN, &[3]), integer(1));
    let address = agent(rows).await;
    let data = tempfile::tempdir().unwrap();
    let observation = plugin(&address.to_string(), data.path()).read().await.unwrap();
    assert!(observation.partial);
    assert_eq!(
        observation.assigned.unwrap(),
        [Assigned {
            mac: "aa:bb:cc:00:00:01".to_owned(),
            name: String::new(),
            ip: None,
            vlan: Some(20),
        }]
    );
}

#[tokio::test]
async fn the_plain_table_is_the_fallback() {
    let mut rows = BTreeMap::new();
    rows.insert(row(FDB, &[170, 187, 204, 0, 0, 1]), integer(4));
    rows.insert(row(PORT_VLAN, &[4]), integer(1));
    let address = agent(rows).await;
    let data = tempfile::tempdir().unwrap();
    let observation = plugin(&address.to_string(), data.path()).read().await.unwrap();
    assert_eq!(observation.assigned.unwrap()[0].vlan, Some(1));
}

#[tokio::test]
async fn a_community_file_for_everyone_is_refused() {
    let data = tempfile::tempdir().unwrap();
    let plugin = plugin("127.0.0.1:1", data.path());
    fs::set_permissions(&plugin.community_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(plugin.read().await.unwrap_err().contains("0600"));
}

/// Answers GETNEXT, but gives the first answer a wrong request id.
async fn forgetful_agent(rows: BTreeMap<Vec<u32>, Vec<u8>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        let mut wrong = true;
        while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
            let (id, oid) = parse_request(&buffer[..size]);
            let reply_id = if std::mem::replace(&mut wrong, false) {
                id + 1
            } else {
                id
            };
            let reply = match rows
                .range((std::ops::Bound::Excluded(oid.clone()), std::ops::Bound::Unbounded))
                .next()
            {
                Some((next, value)) => answer(reply_id, next, value),
                None => answer(reply_id, &oid, &tlv(TAG_END_OF_MIB, &[])),
            };
            socket.send_to(&reply, from).await.unwrap();
        }
    });
    address
}

/// An answer with an error status, like the switch refusing the community.
fn refusal(id: u32, error: u32) -> Vec<u8> {
    let binding = tlv(TAG_SEQUENCE, &[encode_oid(&[1, 3]), tlv(TAG_NULL, &[])].concat());
    let bindings = tlv(TAG_SEQUENCE, &binding);
    let pdu = tlv(
        TAG_RESPONSE,
        &[integer(id), integer(error), integer(0), bindings].concat(),
    );
    tlv(
        TAG_SEQUENCE,
        &[integer(VERSION_2C), tlv(TAG_OCTET_STRING, b"secret"), pdu].concat(),
    )
}

#[tokio::test]
async fn a_hostname_gets_the_default_port() {
    let session = Session::open("localhost", "secret".to_owned()).await.unwrap();
    assert_eq!(session.community, "secret");
}

#[tokio::test]
async fn an_unknown_host_is_reported() {
    let data = tempfile::tempdir().unwrap();
    let error = plugin("no.such.host.invalid", data.path())
        .read()
        .await
        .unwrap_err();
    assert!(error.contains("no.such.host.invalid"), "{error}");
}

#[tokio::test]
async fn a_silent_switch_gives_up() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let data = tempfile::tempdir().unwrap();
    let error = plugin(&address.to_string(), data.path())
        .read()
        .await
        .unwrap_err();
    assert!(error.contains("no answer"), "{error}");
}

#[tokio::test]
async fn an_answer_with_the_wrong_id_is_asked_again() {
    let mut rows = BTreeMap::new();
    rows.insert(row(VLAN_FDB, &[170, 187, 204, 0, 0, 1]), integer(2));
    rows.insert(row(PORT_VLAN, &[2]), integer(20));
    let address = forgetful_agent(rows).await;
    let data = tempfile::tempdir().unwrap();
    let observation = plugin(&address.to_string(), data.path()).read().await.unwrap();
    assert_eq!(observation.assigned.unwrap()[0].vlan, Some(20));
}

#[tokio::test]
async fn an_error_answer_is_reported() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
            let (id, _) = parse_request(&buffer[..size]);
            socket.send_to(&refusal(id, 5), from).await.unwrap();
        }
    });
    let data = tempfile::tempdir().unwrap();
    let error = plugin(&address.to_string(), data.path())
        .read()
        .await
        .unwrap_err();
    assert_eq!(error, "the switch answered error 5");
}

#[tokio::test]
async fn a_garbage_answer_cannot_be_read() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((_, from)) = socket.recv_from(&mut buffer).await {
            socket.send_to(b"rubbish", from).await.unwrap();
        }
    });
    let data = tempfile::tempdir().unwrap();
    let error = plugin(&address.to_string(), data.path())
        .read()
        .await
        .unwrap_err();
    assert_eq!(error, "the switch sent an answer that cannot be read");
}

#[test]
fn value_types_are_read_from_the_answer() {
    // a counter, a gauge and time ticks are numbers
    for tag in [0x41_u8, 0x42, 0x43] {
        let parsed = response(&answer(3, &[1, 3], &tlv(tag, &[7]))).unwrap();
        assert_eq!(parsed.id, 3);
        assert_eq!(parsed.error, 0);
        assert_eq!(parsed.oid, [1, 3]);
        assert_eq!(parsed.value, Some(Value::Number(7)));
    }
    // an octet string is something else
    let parsed = response(&answer(3, &[1, 3], &tlv(TAG_OCTET_STRING, b"seven"))).unwrap();
    assert_eq!(parsed.value, Some(Value::Other));
    // there is no value any more
    let parsed = response(&answer(3, &[1, 3], &tlv(0x80_u8, &[]))).unwrap();
    assert_eq!(parsed.value, None);
    let parsed = response(&answer(3, &[1, 3], &tlv(0x81, &[]))).unwrap();
    assert_eq!(parsed.value, None);
}

#[test]
fn broken_lengths_and_oids_are_refused() {
    // a length that is missing, too long or not there at all
    assert!(split(&[TAG_SEQUENCE, 0x80]).is_none());
    assert!(split(&[TAG_SEQUENCE, 0x85, 1, 2, 3, 4, 5]).is_none());
    assert!(split(&[TAG_INTEGER, 5, 1, 2]).is_none());
    // an OID that does not end or overflows a u32
    assert!(decode_oid(&[]).is_none());
    assert!(decode_oid(&[0x2b, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81]).is_none());
}

#[tokio::test]
async fn short_rows_and_missing_vlans_drop_out() {
    let mut rows = BTreeMap::new();
    // an index too short for a MAC address, and one that does not fit into a byte
    rows.insert(row(VLAN_FDB, &[7]), integer(2));
    rows.insert(row(VLAN_FDB, &[1, 300, 187, 204, 0, 0, 9]), integer(2));
    // port 5 has a VLAN too big for a u16, port 6 has no VLAN row at all
    rows.insert(row(VLAN_FDB, &[8, 170, 187, 204, 0, 0, 8]), integer(5));
    rows.insert(row(VLAN_FDB, &[9, 170, 187, 204, 0, 0, 7]), integer(6));
    rows.insert(row(PORT_VLAN, &[5]), integer(70_000));
    rows.insert(row(PORT_VLAN, &[9]), tlv(TAG_OCTET_STRING, b"twenty"));
    let address = agent(rows).await;
    let data = tempfile::tempdir().unwrap();
    let observation = plugin(&address.to_string(), data.path()).read().await.unwrap();
    assert_eq!(
        observation.assigned.unwrap(),
        [
            Assigned {
                mac: "aa:bb:cc:00:00:07".to_owned(),
                name: String::new(),
                ip: None,
                vlan: None,
            },
            Assigned {
                mac: "aa:bb:cc:00:00:08".to_owned(),
                name: String::new(),
                ip: None,
                vlan: None,
            },
        ]
    );
}

#[tokio::test]
async fn the_plugin_reports_name_and_kind() {
    let data = tempfile::tempdir().unwrap();
    let plugin = plugin("127.0.0.1:1", data.path());
    assert_eq!(plugin.name(), "switch");
    assert_eq!(plugin.kind(), "snmp");
    assert!(plugin.observe().await.is_err());
}

#[test]
fn incomplete_settings_are_refused() {
    let data = tempfile::tempdir().unwrap();
    assert!(Snmp::new("switch".to_owned(), toml::Table::new(), data.path()).is_err());
}

#[tokio::test]
async fn an_agent_that_does_not_move_is_stopped() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let fixed = row(VLAN_FDB, &[1]);
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
            let (id, _) = parse_request(&buffer[..size]);
            socket
                .send_to(&answer(id, &fixed, &integer(2)), from)
                .await
                .unwrap();
        }
    });
    let data = tempfile::tempdir().unwrap();
    // the walk stops at the repeated OID, so no device is found
    let observation = plugin(&address.to_string(), data.path()).read().await.unwrap();
    assert_eq!(observation.assigned.unwrap(), Vec::<Assigned>::new());
}
