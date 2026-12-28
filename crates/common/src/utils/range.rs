use std::fmt;

use anyhow::anyhow;

pub trait Ordered: PartialOrd + Copy {}

// Blanket by design: `Ordered` is a marker alias for `PartialOrd + Copy`.
impl<T: PartialOrd + Copy> Ordered for T {}

pub trait Integer: Ordered + Ord {
    fn zero() -> Self;
    #[must_use]
    fn wrapping_inc(self) -> Self;
}

pub trait Unsigned: Integer {
    /// Converts `val` to `Self`, returning `None` when it does not fit.
    fn try_from_u64(val: u64) -> Option<Self>;
}

pub trait Signed: Integer {
    /// Converts `val` to `Self`, returning `None` when it does not fit.
    fn try_from_i64(val: i64) -> Option<Self>;
}

macro_rules! impl_integer {
    ($($t:ty),*) => {
        $(
            impl Integer for $t {
                fn zero() -> Self {
                    0
                }

                fn wrapping_inc(self) -> Self {
                    self.wrapping_add(1)
                }
            }
        )*
    };
}

impl_integer!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

macro_rules! impl_unsigned {
    ($($t:ty),*) => {
        $(
            impl Unsigned for $t {
                fn try_from_u64(val: u64) -> Option<Self> {
                    <$t>::try_from(val).ok()
                }
            }
        )*
    };
}

impl_unsigned!(u8, u16, u32, u64, usize);

macro_rules! impl_signed {
    ($($t:ty),*) => {
        $(
            impl Signed for $t {
                fn try_from_i64(val: i64) -> Option<Self> {
                    <$t>::try_from(val).ok()
                }
            }
        )*
    };
}

impl_signed!(i8, i16, i32, i64, isize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range<T> {
    pub(crate) start: T,
    pub(crate) end: T,
}

pub fn new_range<T: Ordered>(start: T, end: T) -> Range<T> {
    if start > end {
        return Range { start: end, end: start };
    }

    Range { start, end }
}

impl<T: Ordered> Range<T> {
    pub fn contains(&self, t: T) -> bool {
        t >= self.start && t <= self.end
    }

    pub fn left_contains(&self, t: T) -> bool {
        t >= self.start && t < self.end
    }

    pub fn right_contains(&self, t: T) -> bool {
        t > self.start && t <= self.end
    }

    pub const fn start(&self) -> T {
        self.start
    }

    pub const fn end(&self) -> T {
        self.end
    }
}

impl<T: Ordered + fmt::Display> Range<T> {
    pub fn string(&self) -> String {
        self.to_string()
    }
}

impl<T: Ordered + fmt::Display> fmt::Display for Range<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            return write!(f, "{}", self.start);
        }
        write!(f, "{}-{}", self.start, self.end)
    }
}

pub fn new_unsigned_range<T: Unsigned>(expected: &str) -> anyhow::Result<Range<T>> {
    new_int_range(expected, parse_unsigned::<T>)
}

pub fn new_signed_range<T: Signed>(expected: &str) -> anyhow::Result<Range<T>> {
    new_int_range(expected, parse_signed::<T>)
}

pub(crate) fn new_int_range<T: Integer>(s: &str, parse_fn: fn(&str) -> anyhow::Result<T>) -> anyhow::Result<Range<T>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(new_range(T::zero(), T::zero()));
    }
    let mut parts = s.split('-');
    let Some(first) = parts.next() else {
        return Err(anyhow!("invalid range: {s}"));
    };
    let Ok(start) = parse_fn(trim_range_chars(first)) else {
        return Err(anyhow!("invalid range: {s}"));
    };
    match (parts.next(), parts.next()) {
        (None, _) => Ok(new_range(start, start)),
        (Some(second), None) => {
            let Ok(end) = parse_fn(trim_range_chars(second)) else {
                return Err(anyhow!("invalid range: {s}"));
            };
            Ok(new_range(start, end))
        }
        (Some(_), Some(_)) => Err(anyhow!("invalid range: {s}")),
    }
}

fn trim_range_chars(s: &str) -> &str {
    s.trim_matches(|c| c == '[' || c == ' ' || c == ']')
}

pub(crate) fn parse_unsigned<T: Unsigned>(s: &str) -> anyhow::Result<T> {
    match s.parse::<u64>() {
        Ok(val) => T::try_from_u64(val).ok_or_else(|| anyhow!("value out of range: {s}")),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn parse_signed<T: Signed>(s: &str) -> anyhow::Result<T> {
    match s.parse::<i64>() {
        Ok(val) => T::try_from_i64(val).ok_or_else(|| anyhow!("value out of range: {s}")),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::ranges::{new_signed_ranges, new_unsigned_ranges};

    #[test]
    fn unsigned_range_parsing_accepts_boundary_values() {
        assert_eq!(new_unsigned_range::<u16>("65535").unwrap(), new_range(65535, 65535));
        assert_eq!(new_unsigned_range::<u16>("0-65535").unwrap(), new_range(0, 65535));
        assert_eq!(new_unsigned_range::<u8>("255").unwrap(), new_range(255, 255));
        assert_eq!(new_unsigned_range::<u8>("0-255").unwrap(), new_range(0, 255));
    }

    #[test]
    fn unsigned_range_parsing_rejects_values_above_the_target_maximum() {
        assert!(new_unsigned_range::<u16>("65536").is_err());
        assert!(new_unsigned_range::<u16>("0-65536").is_err());
        assert!(new_unsigned_range::<u8>("256").is_err());
        assert!(new_unsigned_range::<u8>("0-256").is_err());
    }

    #[test]
    fn signed_range_parsing_accepts_and_rejects_i8_boundaries() {
        assert_eq!(new_signed_range::<i8>("127").unwrap(), new_range(127, 127));
        assert!(new_signed_range::<i8>("128").is_err());
    }

    #[test]
    fn range_lists_reject_values_above_the_target_maximum() {
        assert_eq!(new_unsigned_ranges::<u8>("0-255").unwrap(), vec![new_range(0, 255)].into());
        assert!(new_unsigned_ranges::<u8>("300").is_err());
        assert_eq!(new_unsigned_ranges::<u16>("0-65535").unwrap(), vec![new_range(0, 65535)].into());
        assert!(new_unsigned_ranges::<u16>("65537").is_err());
        assert!(new_signed_ranges::<i8>("128").is_err());
    }
}
