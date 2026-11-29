//! # pefile-rs
//!
//! A pure-Rust, zero-dependency, comprehensive port of Ero Carrera's Python `pefile` library.
//! Designed for malware analysis, reverse engineering, PE parsing, and security tooling.

pub mod directories;
pub mod error;
pub mod headers;
pub mod pe;
pub mod sections;
pub mod utils;

pub use directories::{
    DebugEntry, ExportDirectory, ExportSymbol, ImportDirectory, ImportSymbol, LoadConfigDirectory,
    RelocationBlock, ResourceDataEntry, ResourceDirectory, ResourceEntry, TlsDirectory,
};
pub use error::PeError;
pub use headers::{DataDirectory, DosHeader, FileHeader, OptionalHeader};
pub use pe::PE;
pub use sections::Section;
