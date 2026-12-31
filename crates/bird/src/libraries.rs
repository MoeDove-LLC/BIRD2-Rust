//! Commands which belong to libraries of protocols, also for tests.

use bird_core::cli::CliCommand;

pub const LIBRARIES: &[&[CliCommand]] = &[bird_te::COMMANDS];
