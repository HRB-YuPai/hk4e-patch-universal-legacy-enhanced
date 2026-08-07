use crate::config::CONFIG;
use crate::util;
use tracing_subscriber::filter::LevelFilter;

pub unsafe fn setup_logging() {
    let default_level = LevelFilter::DEBUG;
    let mut selected_level = default_level;

    if let Some(config_level_text) = unsafe { CONFIG.logLevel.clone() } {
        match config_level_text.parse::<LevelFilter>() {
            Ok(parsed_level) => {
                selected_level = parsed_level;
                println!(
                    "Logging level set by config log_level={}",
                    config_level_text
                );
            }
            Err(_) => {
                println!(
                    "Invalid config log_level=`{}`. Using default level `{}`.",
                    config_level_text, default_level
                );
            }
        }
    }

    if let Ok(level_text) = std::env::var("HK4E_LOG_LEVEL") {
        match level_text.parse::<LevelFilter>() {
            Ok(parsed_level) => {
                selected_level = parsed_level;
                println!(
                    "Logging level overridden by environment HK4E_LOG_LEVEL={}",
                    level_text
                );
            }
            Err(_) => {
                println!(
                    "Invalid HK4E_LOG_LEVEL=`{}`. Keeping level `{}`.",
                    level_text, selected_level
                );
            }
        }
    }

    tracing_subscriber::fmt()
        .with_ansi(!util::is_wine())
        .with_max_level(selected_level)
        .with_target(false)
        .init();

    println!("Tracing initialized at level: {}", selected_level);
}
