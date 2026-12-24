//! Light client without line editing (`client/birdcl.c`).

use bird_client::Variant;
use std::process::ExitCode;

fn main() -> ExitCode {
    bird_client::main(Variant::Light)
}
