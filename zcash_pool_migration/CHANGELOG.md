# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- `zcash_pool_migration::engine::MigrationStatus` and
  `zcash_pool_migration::satisfiability::UnsatisfiableKind` implement `FromStr` instead of
  `TryFrom<&str>`. Replace `try_from(s)` with `from_str(s)` or `s.parse()`; the error types
  are unchanged.

## [0.1.0] - 2026-08-18

Initial release.
