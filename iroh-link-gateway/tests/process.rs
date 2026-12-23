//! Runs the gateway binary as a process, as its service does, without installing a service.
use std::{
    fs,
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const GATEWAY: &str = env!("CARGO_BIN_EXE_iroh-link-gateway");

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_gateway(args: &[&str]) -> KillOnDrop {
    let child = Command::new(GATEWAY)
        .args(args)
        .env_remove("IROH_ADDR_INDEX")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    KillOnDrop(child)
}

#[test]
fn saved_arguments_in_the_state_dir_choose_the_port() {
    let state = tempfile::tempdir().unwrap();
    let state_dir = state.path().join("state with spaces");
    fs::create_dir(&state_dir).unwrap();
    let port = free_port();
    let saved = format!(r#"["--listen","127.0.0.1:{port}","--index-server","127.0.0.1:9"]"#);
    fs::write(state_dir.join("arguments.json"), &saved).unwrap();

    let mut process = start_gateway(&["--state-dir", state_dir.to_str().unwrap()]);

    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "the gateway exited before it listened"
        );
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the gateway never listened"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        fs::read_to_string(state_dir.join("arguments.json")).unwrap(),
        saved
    );
}

#[test]
fn occupied_port_fails_without_stopping_its_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let mut process = start_gateway(&["--listen", &addr, "--index-server", "127.0.0.1:9"]);

    let start = Instant::now();
    let status = loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the gateway kept running"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success());
    assert!(TcpStream::connect(&addr).is_ok());
}
