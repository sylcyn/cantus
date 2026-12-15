//! `cantus-broker` — Standalone executable hosting a `Clef` identity node and blind `Cadence` relay.

use cantus_cadence::SyncChannel;
use cantus_clef::ClefMode;

fn main() {
    let info = cantus_core::version_info();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cantus-broker {info}");
        return;
    }

    let mode = ClefMode::NetworkNode;
    let channel = SyncChannel::DurableOps;
    println!("cantus-broker {info} [mode={mode:?}, channel={channel:?}]");
}
