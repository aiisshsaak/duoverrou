//! Native-messaging host mode (decision D3).
//!
//! Chrome/Edge start DuoVerrou's own executable with the calling
//! extension's origin as first argument (`chrome-extension://<id>/`), and
//! talk to it on stdin/stdout. In that mode DuoVerrou opens no window: it
//! only relays frames between the browser and the running app over the
//! named pipe. It holds no keys and cannot read the (end-to-end encrypted)
//! messages; it only enforces the size limits.
//!
//! The relay is strictly request → reply: one frame from the browser, then
//! exactly one frame back from the app (synchronous pipes serialise reads
//! and writes on a handle, so the two must never wait at the same time).

use std::io::{self, Write};

use duoverrou_core::native::{read_frame, write_frame, MAX_REPLY, MAX_REQUEST};

use super::pipe;

pub const ORIGIN_PREFIX: &str = "chrome-extension://";

/// The extension origin if this process was started by a browser as a
/// native-messaging host.
pub fn launch_origin(args: &[std::ffi::OsString]) -> Option<String> {
    let a = args.get(1)?.to_str()?;
    (a.starts_with(ORIGIN_PREFIX) && a.len() < 128).then(|| a.to_string())
}

fn reply_error(out: &mut impl Write, code: &str) {
    let _ = write_frame(out, format!(r#"{{"t":"error","code":"{code}"}}"#).as_bytes(), MAX_REPLY);
}

/// Relay until the browser or the app closes the connection.
pub fn run(origin: String) {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut conn = match pipe::connect() {
        Ok(c) => c,
        Err(_) => {
            // Answer the first request so the extension can say "open DuoVerrou".
            if let Ok(Some(_)) = read_frame(&mut stdin, MAX_REQUEST) {
                reply_error(&mut stdout, "DESKTOP_NOT_RUNNING");
            }
            return;
        }
    };
    // First frame on the pipe: who launched us, as told by the browser.
    let hello = serde_json::json!({ "t": "host", "origin": origin }).to_string();
    if write_frame(&mut conn, hello.as_bytes(), MAX_REQUEST).is_err() {
        return;
    }
    if !matches!(read_frame(&mut conn, MAX_REPLY), Ok(Some(_))) {
        return; // refused (unknown extension) or app closing
    }
    loop {
        let req = match read_frame(&mut stdin, MAX_REQUEST) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(_) => {
                reply_error(&mut stdout, "BAD_REQUEST");
                return;
            }
        };
        if write_frame(&mut conn, &req, MAX_REQUEST).is_err() {
            reply_error(&mut stdout, "DESKTOP_NOT_RUNNING");
            return;
        }
        match read_frame(&mut conn, MAX_REPLY) {
            Ok(Some(rep)) => {
                if write_frame(&mut stdout, &rep, MAX_REPLY).is_err() {
                    return;
                }
            }
            _ => {
                reply_error(&mut stdout, "DESKTOP_NOT_RUNNING");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::launch_origin;
    use std::ffi::OsString;

    #[test]
    fn only_a_browser_launch_starts_host_mode() {
        let a = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(launch_origin(&a(&["app.exe", "chrome-extension://abcdefghijklmnopabcdefghijklmnop/", "--parent-window=0"])).as_deref(), Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
        assert_eq!(launch_origin(&a(&["app.exe"])), None);
        assert_eq!(launch_origin(&a(&["app.exe", "--start-sync"])), None);
        assert_eq!(launch_origin(&a(&["app.exe", "https://evil.example/"])), None);
        assert_eq!(launch_origin(&a(&["app.exe", &format!("chrome-extension://{}", "a".repeat(200))])), None);
    }
}
