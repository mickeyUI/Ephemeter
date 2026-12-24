//! Pure logic that turns raw process / connection / rule data into the
//! application list shown by the UI. Platform independent and unit tested.

use crate::models::*;
use crate::policy;
use std::collections::{HashMap, HashSet};

fn group_key(p: &ProcessInfo) -> String {
    match &p.exe_path {
        Some(path) => policy::normalize(path),
        None => format!("name:{}", p.name.to_lowercase()),
    }
}

fn pretty_name(p: &ProcessInfo) -> String {
    let stem = p.name.strip_suffix(".exe").or_else(|| p.name.strip_suffix(".EXE")).unwrap_or(&p.name);
    stem.to_string()
}

/// `rules`: `Some` when the enforcement service answered, `None` if unreachable.
/// Associates connections with applications (fills `app_id`/`app_name`) and
/// returns the application list sorted by name.
pub fn build_applications(
    processes: &[ProcessInfo],
    connections: &mut [Connection],
    rules: Option<&[Rule]>,
    own_paths: &[String],
) -> Vec<Application> {
    let mut groups: HashMap<String, Vec<&ProcessInfo>> = HashMap::new();
    for p in processes {
        groups.entry(group_key(p)).or_default().push(p);
    }

    // pid -> group key, validated against process start time when the
    // connection carries one (PID reuse protection).
    let mut pid_index: HashMap<u32, (String, u64)> = HashMap::new();
    for p in processes {
        pid_index.insert(p.pid, (group_key(p), p.start_time));
    }

    let rule_by_key: HashMap<String, &Rule> = rules
        .unwrap_or(&[])
        .iter()
        .map(|r| (policy::normalize(&r.path), r))
        .collect();

    let mut apps: Vec<Application> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for (key, procs) in &groups {
        let first = procs[0];
        let exe_path = procs.iter().find_map(|p| p.exe_path.clone());
        let display = procs.iter().find_map(|p| p.display_name.clone()).unwrap_or_else(|| pretty_name(first));
        let rule = rule_by_key.get(key).map(|r| (*r).clone());
        let (can_block, reason) = match &exe_path {
            None => (false, Some("Executable path is not accessible (protected process); WFP rules need the executable identity.".to_string())),
            Some(p) => match policy::check_blockable(p, own_paths) {
                Ok(()) => (true, None),
                Err(e) => (false, Some(e)),
            },
        };
        let mut pids: Vec<u32> = procs.iter().map(|p| p.pid).collect();
        pids.sort_unstable();
        let mut plist: Vec<ProcessInfo> = procs.iter().map(|p| (*p).clone()).collect();
        plist.sort_by_key(|p| p.pid);
        seen.insert(key.clone());
        apps.push(Application {
            id: key.clone(),
            name: first.name.clone(),
            display_name: display,
            exe_path,
            path_accessible: procs.iter().any(|p| p.exe_path.is_some()),
            running: true,
            pids,
            process_count: procs.len(),
            processes: plist,
            status: status_of(&rule, rules.is_some()),
            // a rule that is not blocking is still shown as allowed
            rule,
            connection_count: 0,
            established_count: 0,
            listening_count: 0,
            uses_network: false,
            can_block,
            cannot_block_reason: reason,
        });
    }

    // Rules whose processes are not running right now stay visible & manageable.
    for (key, r) in &rule_by_key {
        if seen.contains(key) {
            continue;
        }
        let name = r.path.rsplit(['\\', '/']).next().unwrap_or(&r.path).to_string();
        apps.push(Application {
            id: key.clone(),
            name,
            display_name: r.display_name.clone(),
            exe_path: Some(r.path.clone()),
            path_accessible: true,
            running: false,
            pids: vec![],
            process_count: 0,
            processes: vec![],
            status: NetStatus::Blocked,
            rule: Some((*r).clone()),
            connection_count: 0,
            established_count: 0,
            listening_count: 0,
            uses_network: false,
            can_block: true,
            cannot_block_reason: None,
        });
    }

    let idx: HashMap<String, usize> = apps.iter().enumerate().map(|(i, a)| (a.id.clone(), i)).collect();
    let name_by_pid: HashMap<u32, &str> = processes.iter().map(|p| (p.pid, p.name.as_str())).collect();

    for c in connections.iter_mut() {
        c.process_name = name_by_pid.get(&c.pid).map(|s| s.to_string()).unwrap_or_else(|| "(unknown)".into());
        let Some((key, start)) = pid_index.get(&c.pid) else {
            c.app_id = None;
            c.app_name = if c.pid == 0 { "System".into() } else { "(process ended)".into() };
            continue;
        };
        if let Some(cs) = c.process_start {
            if cs != 0 && *start != 0 && cs != *start {
                // PID was reused between table read and process snapshot.
                c.app_id = None;
                c.app_name = "(process ended)".into();
                continue;
            }
        }
        c.process_start = Some(*start);
        if let Some(&i) = idx.get(key) {
            let a = &mut apps[i];
            a.connection_count += 1;
            match c.kind {
                ConnectionKind::Established => a.established_count += 1,
                ConnectionKind::Listening => a.listening_count += 1,
                _ => {}
            }
            c.app_id = Some(a.id.clone());
            c.app_name = a.display_name.clone();
        }
    }
    for a in apps.iter_mut() {
        a.uses_network = a.established_count > 0;
    }

    apps.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()).then(a.id.cmp(&b.id)));
    apps
}

fn status_of(rule: &Option<Rule>, service_known: bool) -> NetStatus {
    if !service_known {
        NetStatus::Unknown
    } else if rule.is_some() {
        NetStatus::Blocked
    } else {
        NetStatus::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, start: u64, name: &str, path: Option<&str>) -> ProcessInfo {
        ProcessInfo { pid, ppid: 1, name: name.into(), exe_path: path.map(|s| s.into()), display_name: None, start_time: start }
    }
    fn conn(pid: u32, start: Option<u64>, kind: ConnectionKind) -> Connection {
        Connection {
            pid, process_start: start, process_name: String::new(), app_id: None, app_name: String::new(),
            protocol: Protocol::Tcp, ipv6: false, local_addr: "1.1.1.1".into(), local_port: 1,
            remote_addr: "2.2.2.2".into(), remote_port: 2, state: "X".into(), kind,
        }
    }

    #[test]
    fn groups_by_path_and_marks_rules() {
        let procs = vec![
            proc(10, 1, "chrome.exe", Some("C:\\P\\chrome.exe")),
            proc(11, 2, "chrome.exe", Some("c:\\p\\CHROME.exe")),
            proc(12, 3, "other.exe", Some("C:\\P\\other.exe")),
            proc(4, 0, "System", None),
        ];
        let rules = vec![Rule { path: "C:\\P\\other.exe".into(), display_name: "Other".into(), created_at: 5, parent_path: None, pending_until: None, enforced: true, filter_count: 4 }];
        let mut conns = vec![conn(10, None, ConnectionKind::Established), conn(11, None, ConnectionKind::Listening), conn(12, None, ConnectionKind::Established)];
        let apps = build_applications(&procs, &mut conns, Some(&rules), &[]);
        assert_eq!(apps.len(), 3);
        let chrome = apps.iter().find(|a| a.name == "chrome.exe").unwrap();
        assert_eq!(chrome.process_count, 2);
        assert_eq!(chrome.established_count, 1);
        assert_eq!(chrome.listening_count, 1);
        assert_eq!(chrome.status, NetStatus::Allowed);
        let other = apps.iter().find(|a| a.name == "other.exe").unwrap();
        assert_eq!(other.status, NetStatus::Blocked);
        let sys = apps.iter().find(|a| a.name == "System").unwrap();
        assert!(!sys.can_block);
    }

    #[test]
    fn pid_reuse_is_not_attributed() {
        let procs = vec![proc(10, 200, "new.exe", Some("C:\\P\\new.exe"))];
        // table read saw pid 10 with start 100 (an older, dead process)
        let mut conns = vec![conn(10, Some(100), ConnectionKind::Established)];
        let apps = build_applications(&procs, &mut conns, Some(&[]), &[]);
        assert_eq!(apps[0].connection_count, 0);
        assert!(conns[0].app_id.is_none());
    }

    #[test]
    fn stopped_rule_stays_listed_and_unknown_status_when_service_down() {
        let rules = vec![Rule { path: "C:\\P\\gone.exe".into(), display_name: "Gone".into(), created_at: 5, parent_path: None, pending_until: None, enforced: true, filter_count: 4 }];
        let apps = build_applications(&[], &mut [], Some(&rules), &[]);
        assert_eq!(apps.len(), 1);
        assert!(!apps[0].running);
        assert_eq!(apps[0].status, NetStatus::Blocked);

        let procs = vec![proc(1, 1, "a.exe", Some("C:\\P\\a.exe"))];
        let apps = build_applications(&procs, &mut [], None, &[]);
        assert_eq!(apps[0].status, NetStatus::Unknown);
    }
}
