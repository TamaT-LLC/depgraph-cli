// Lang items that rust-analyzer needs to lower `for`, `?`, and range
// expressions. `hir_project.rs` loads this file as a crate of its own when no
// attested sysroot is available. It is analysis input, not a module of this
// worker: only the items and their signatures matter, and nothing here runs.
// `a..=b` needs a lang item only under `#![feature(new_range)]`, which uses the
// types of `core::range` at the end.
#![feature(lang_items)]

pub enum Option<T> {
    #[lang = "None"]
    None,
    #[lang = "Some"]
    Some(T),
}

pub enum ControlFlow<B, C> {
    #[lang = "Continue"]
    Continue(C),
    #[lang = "Break"]
    Break(B),
}

pub trait Iterator {
    type Item;

    #[lang = "next"]
    fn next(&mut self) -> Option<Self::Item>;
}

pub trait IntoIterator {
    type IntoIter;

    #[lang = "into_iter"]
    fn into_iter(self) -> Self::IntoIter;
}

pub trait Try {
    type Output;
    type Residual;

    #[lang = "branch"]
    fn branch(self) -> ControlFlow<Self::Residual, Self::Output>;
}

#[lang = "Range"]
pub struct Range<T> {
    pub start: T,
    pub end: T,
}

#[lang = "RangeFrom"]
pub struct RangeFrom<T> {
    pub start: T,
}

#[lang = "RangeTo"]
pub struct RangeTo<T> {
    pub end: T,
}

#[lang = "RangeToInclusive"]
pub struct RangeToInclusive<T> {
    pub end: T,
}

pub mod range {
    #[lang = "RangeCopy"]
    pub struct Range<T> {
        pub start: T,
        pub end: T,
    }

    #[lang = "RangeFromCopy"]
    pub struct RangeFrom<T> {
        pub start: T,
    }

    #[lang = "RangeInclusiveCopy"]
    pub struct RangeInclusive<T> {
        pub start: T,
        pub last: T,
    }

    #[lang = "RangeToInclusiveCopy"]
    pub struct RangeToInclusive<T> {
        pub last: T,
    }
}
