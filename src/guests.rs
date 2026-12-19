//! What a scan changes in the list: unknown devices join the default group, and interfaces that were not seen for
//! their days are shown as missing and later removed. The last-seen dates and the missing marks are kept apart from
//! the list.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::AppState;
use crate::compare::Observation;
use crate::config::{Config, Group};
use crate::devices::{DeviceList, Interface, is_valid_name, write_private};

/// Days after which a device in the default group that was not seen is removed when no other setting applies.
pub(crate) const PRUNE_AFTER_DAYS: u64 = 30;
const DAY: u64 = 86_400;

/// Seconds since the epoch.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn seen_path(state: &AppState) -> PathBuf {
    state.inner.history_path.with_file_name("last-seen")
}

/// When an interface was last seen and whether it is shown as missing.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    /// Seconds since the epoch of the last scan that saw the interface.
    at: u64,
    /// The interface is shown as missing.
    missing: bool,
}

/// Reads `<mac> <seconds>` and `<mac> <seconds> missing` lines, skipping a line that does not fit.
fn read_seen(path: &Path) -> HashMap<String, Seen> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let mac = fields.next()?.to_owned();
            let at = fields.next()?.parse().ok()?;
            let missing = match fields.next() {
                None => false,
                Some("missing") => true,
                Some(_) => return None,
            };
            if fields.next().is_some() {
                return None;
            }
            Some((mac, Seen { at, missing }))
        })
        .collect()
}

fn write_seen(path: &Path, seen: &HashMap<String, Seen>) {
    let mut lines: Vec<String> = seen
        .iter()
        .map(|(mac, entry)| {
            let mark = if entry.missing { " missing" } else { "" };
            format!("{mac} {}{mark}\n", entry.at)
        })
        .collect();
    lines.sort_unstable();
    if let Err(error) = write_private(path, &lines.concat()) {
        tracing::error!("cannot write {}: {error}", path.display());
    }
}

/// A DNS name from the host name a device sent, or from its MAC address.
pub(crate) fn suggested_name(hostname: &str, mac: &str) -> String {
    let mut name = String::new();
    let mut separator = false;
    for character in hostname.chars() {
        if character.is_ascii_alphanumeric() {
            if separator && !name.is_empty() {
                name.push('-');
            }
            name.push(character.to_ascii_lowercase());
            separator = false;
        } else if !name.is_empty() {
            separator = true;
        }
    }
    if is_valid_name(&name) {
        name
    } else {
        let suffix = mac.replace(':', "");
        format!("device-{}", &suffix[suffix.len().saturating_sub(6)..])
    }
}

/// The name, or the name with a number if it is taken.
fn unique_name(list: &DeviceList, name: &str) -> String {
    let taken = |candidate: &str| {
        list.interfaces
            .iter()
            .any(|interface| interface.name.eq_ignore_ascii_case(candidate))
    };
    if !taken(name) {
        return name.to_owned();
    }
    (2..1000)
        .map(|number| {
            let suffix = format!("-{number}");
            let base: String = name.chars().take(63 - suffix.len()).collect();
            format!("{}{suffix}", base.trim_end_matches('-'))
        })
        .find(|candidate| !taken(candidate))
        .unwrap_or_default()
}

/// The days of both stages: the setting of the interface, then of the group, then the default rules.
fn prune_days(interface: &Interface, group: &Group, is_default: bool) -> (u64, u64) {
    let missing = u64::from(
        interface
            .missing_after_days
            .or(group.missing_after_days)
            .unwrap_or(0),
    );
    let remove = interface
        .remove_after_days
        .or(group.remove_after_days)
        .map_or(if is_default { PRUNE_AFTER_DAYS } else { 0 }, u64::from);
    (missing, remove)
}

/// MACs of the devices shown as missing.
pub(crate) fn missing(state: &AppState) -> HashSet<String> {
    read_seen(&seen_path(state))
        .into_iter()
        .filter_map(|(mac, entry)| entry.missing.then_some(mac))
        .collect()
}

/// Marks interfaces past their missing days and removes those past their remove days.
fn prune(
    list: &mut DeviceList,
    config: &Config,
    default: &str,
    seen: &mut HashMap<String, Seen>,
    now: u64,
    complete: bool,
) -> (Vec<String>, bool) {
    let mut texts = Vec::new();
    let mut left = false;
    let mut tracked: HashSet<String> = HashSet::new();
    list.interfaces.retain(|interface| {
        let Some(group) = config.groups.iter().find(|group| group.name == interface.group) else {
            return true;
        };
        let (missing_days, remove_days) = prune_days(interface, group, interface.group == default);
        if missing_days == 0 && remove_days == 0 {
            return true;
        }
        tracked.insert(interface.mac.clone());
        let entry = seen.entry(interface.mac.clone()).or_insert(Seen {
            at: now,
            missing: false,
        });
        if !complete {
            return true;
        }
        let away = now.saturating_sub(entry.at);
        if remove_days > 0 && away >= remove_days * DAY {
            seen.remove(&interface.mac);
            texts.push(format!(
                "{} removed from {}: not seen for {remove_days} days",
                interface.name,
                group.title()
            ));
            left = true;
            return false;
        }
        if missing_days > 0 && !entry.missing && away >= missing_days * DAY {
            entry.missing = true;
            texts.push(format!(
                "{} in {} is missing: not seen for {missing_days} days",
                interface.name,
                group.title()
            ));
        }
        true
    });
    seen.retain(|mac, _| tracked.contains(mac));
    (texts, left)
}

/// Takes in one scan: adds unknown devices to the default group, marked as new. An interface that was not seen for
/// its missing days is shown as missing, and after its remove days it leaves the list. Marking and removing need an
/// answer from every plugin (`complete`), a device seen again is always back. Returns texts for the history and the
/// notifications.
pub(crate) fn take_in(
    state: &AppState,
    observations: &[&Observation],
    complete: bool,
    now: u64,
) -> Vec<String> {
    let config = state.groups();
    let default = config.default_group.clone();
    let Ok(_guard) = state.inner.write_lock.lock() else {
        return Vec::new();
    };
    let Ok(mut list) = state.devices() else {
        return Vec::new();
    };
    let mut present: Vec<(String, String)> = Vec::new();
    for observed in observations.iter().flat_map(|observation| &observation.present) {
        let mac = observed.mac.to_ascii_lowercase();
        match present.iter_mut().find(|(known, _)| *known == mac) {
            Some((_, hostname)) if hostname.is_empty() => hostname.clone_from(&observed.hostname),
            Some(_) => {}
            None => present.push((mac, observed.hostname.clone())),
        }
    }
    let known: HashSet<String> = list
        .interfaces
        .iter()
        .map(|interface| interface.mac.clone())
        .collect();
    let mut texts = Vec::new();
    let mut changed = false;
    if let Some(group) = config.groups.iter().find(|group| group.name == default) {
        for (mac, hostname) in present.iter().filter(|(mac, _)| !known.contains(mac)) {
            let name = unique_name(&list, &suggested_name(hostname, mac));
            texts.push(format!("New device {name} ({mac}) added to {}", group.title()));
            list.interfaces.push(Interface {
                name,
                mac: mac.clone(),
                group: default.clone(),
                ip: None,
                self_assigned: false,
                unreviewed: true,
                note: String::new(),
                device: String::new(),
                missing_after_days: None,
                remove_after_days: None,
            });
            changed = true;
        }
    }
    let path = seen_path(state);
    let mut seen = read_seen(&path);
    let here: HashSet<&str> = present.iter().map(|(mac, _)| mac.as_str()).collect();
    for interface in &list.interfaces {
        if !here.contains(interface.mac.as_str()) {
            continue;
        }
        let Some(group) = config.groups.iter().find(|group| group.name == interface.group) else {
            continue;
        };
        if seen.get(&interface.mac).is_some_and(|entry| entry.missing) {
            texts.push(format!("{} in {} is back", interface.name, group.title()));
        }
    }
    for (mac, _) in &present {
        seen.insert(
            mac.clone(),
            Seen {
                at: now,
                missing: false,
            },
        );
    }
    let (pruned, left) = prune(&mut list, &config, &default, &mut seen, now, complete);
    texts.extend(pruned);
    if left {
        changed = true;
    }
    if changed {
        if let Err(error) = list.save(&state.inner.devices_path, &config.group_names()) {
            tracing::error!("cannot save the devices found by a scan: {error}");
            return Vec::new();
        }
        state.forget_pending();
    }
    write_seen(&path, &seen);
    texts
}

#[cfg(test)]
mod tests;
