//! A versioned terminal that waits for a decision before any Wire registration.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        assert_eq!(
            std::env::var("AGY_CLI_DISABLE_AUTO_UPDATE").unwrap(),
            "true"
        );
        println!("{}", env!("FIXTURE_AGY_VERSION"));
        return;
    }
    println!("Waiting for a menu choice");
    for line in std::io::stdin().lines() {
        assert!(line.unwrap().is_empty());
        println!("Received Enter");
    }
}
