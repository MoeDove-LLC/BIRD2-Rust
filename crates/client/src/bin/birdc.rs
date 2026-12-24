//! Interactive client with line editing (`client/birdc.c`).

use bird_client::Variant;
use std::process::ExitCode;

fn main() -> ExitCode {
    bird_client::main(Variant::Full)
}
