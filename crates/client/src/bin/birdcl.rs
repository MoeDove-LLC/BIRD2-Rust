//! Light client without line editing (`client/birdcl.c`).

#![cfg_attr(all(not(test), target_env = "gnu"), no_main)]

use bird_client::Variant;

bird_sys::program!(start);

fn start() -> i32 {
    bird_client::main(Variant::Light)
}
