mod cli;
mod config;
mod filter;
mod logging;
mod runtime;

use std::process;

use cli::Application;

fn main() {
    process::exit(Application::run());
}
