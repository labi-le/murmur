use murmur_common::atomic::type_::{Bool, new_bool};

/// `StoreSelected` is a global switch for storing selected proxy to cache.
pub static STORE_SELECTED: Bool = new_bool(true);
