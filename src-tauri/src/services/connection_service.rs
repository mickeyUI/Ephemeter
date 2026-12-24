//! Connection monitoring (UI side): reads the OS tables and tags each row
//! with its owning application. Rows that vanish between refreshes simply do
//! not appear in the next snapshot; the frontend keeps no stale copies.

use netcontrol_core::models::Connection;
use netcontrol_core::windows::networking;

pub fn read_connections() -> Result<Vec<Connection>, String> {
    networking::list_connections()
}
