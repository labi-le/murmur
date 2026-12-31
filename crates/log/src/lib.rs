// Test code is exempt from the production panic posture: the bans on `unwrap`,
// `expect`, `panic`, indexing and casts exist to keep a long-lived server process
// alive, and a failing test is supposed to abort. Style tiers are exempt for the
// same reason -- the scaffolding around an assertion is not product code.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::pedantic,
        clippy::nursery
    )
)]

pub mod level;
pub mod log;
pub mod sing;

pub use self::level::{LOG_LEVEL_MAPPING, LogLevel};

pub use tracing;
pub use tracing::Instrument;

pub use self::log::{
    Event, Field, enabled, init, level, set_level, subscribe, subscribe_with_level, subscriber_count, un_subscribe,
};
