//! Local-only relay for the browser suite. Retain normal verification and exit on stdin EOF.
use pigeon_relay::{serve_on, AppState, Config, Verifier};
use std::net::Ipv4Addr;

#[tokio::main]
async fn main() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().to_owned(),
        ..Config::default()
    };
    let state = AppState::new(config, Verifier::Pgp).unwrap();
    let server = serve_on(state, Ipv4Addr::LOCALHOST, 0).await.unwrap();
    println!("{}", server.port);
    std::io::stdin().read_line(&mut String::new()).unwrap();
    let _ = server.shutdown.send(true);
}
