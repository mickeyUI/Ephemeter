//! Ephemeter core: everything that is not UI.
//!
//! * `windows::*`  - native Windows APIs (processes, IP Helper, WFP, elevation)
//! * `services::enforcement_service` - the rule orchestration run by the elevated service
//! * `database`    - SQLite store of block rules
//! * `policy`      - what must never be blocked
//! * `grouping`    - pure application/connection grouping logic
//! * `ipc`         - UI <-> service protocol over a named pipe

pub mod budgets;
pub mod database;
pub mod grouping;
pub mod ipc;
pub mod logging;
pub mod models;
pub mod policies;
pub mod policy;
pub mod services;

#[cfg(windows)]
pub mod windows;
