//! The upkeep schedule (`SENTINEL_SCHEDULE`): checkpoint (with the ledger on), a full verify and
//! a prune, at the PHP twin's frequencies.

use laravel::container::Registrar;
use laravel::schedule::Task;

use crate::config::SentinelConfig;

/// Applies a PHP frequency name; `false` for `off` or an unknown name.
fn frequency(task: &mut Task, name: &str) -> bool {
    match name {
        "everyMinute" => task.every_minute(),
        "everyTwoMinutes" => task.every_two_minutes(),
        "everyFiveMinutes" => task.every_five_minutes(),
        "everyTenMinutes" => task.every_ten_minutes(),
        "everyFifteenMinutes" => task.every_fifteen_minutes(),
        "everyThirtyMinutes" => task.every_thirty_minutes(),
        "hourly" => task.hourly(),
        "everyTwoHours" => task.every_two_hours(),
        "everyThreeHours" => task.every_three_hours(),
        "everyFourHours" => task.every_four_hours(),
        "everySixHours" => task.every_six_hours(),
        "daily" => task.daily(),
        "weekly" => task.weekly(),
        _ => return false,
    };
    true
}

/// The upkeep tasks: `(command, arguments, frequency)`.
pub(crate) fn tasks(config: &SentinelConfig) -> Vec<(&'static str, Vec<&'static str>, String)> {
    if !config.schedule.0 {
        return Vec::new();
    }
    let mut tasks = Vec::new();
    let mut add = |command, args, frequency: &str| {
        if frequency != "off" && !frequency.is_empty() {
            tasks.push((command, args, frequency.to_owned()));
        }
    };
    if config.ledger.0 {
        add("sentinel:checkpoint", Vec::new(), &config.schedule_checkpoint);
    }
    let verify = if config.ledger.0 {
        vec!["--allow-empty", "--ledger"]
    } else {
        vec!["--allow-empty"]
    };
    add("sentinel:verify", verify, &config.schedule_verify);
    add("sentinel:prune", Vec::new(), &config.schedule_prune);
    tasks
}

/// Registers the upkeep tasks (`withoutOverlapping`, as PHP; the frequencies were validated with
/// the config, so an unknown one can't reach here and falls back to daily).
pub(crate) fn register(app: &mut Registrar) {
    let config = app.config().section::<SentinelConfig>().clone();
    for (command, args, every) in tasks(&config) {
        let task = app.schedule().command(command);
        task.args(args).without_overlapping();
        if !frequency(task, &every) {
            task.daily();
        }
    }
}
