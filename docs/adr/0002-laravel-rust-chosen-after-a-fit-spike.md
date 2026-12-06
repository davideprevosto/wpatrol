# 0002 · Laravel Rust is the framework if a spike proves it fits a static, server-less CLI

Status: proposed · Contracts: none · Epic: "Spike: Laravel Rust fit" on GitHub

## Context

The maintainer asked to build the port with Laravel Rust (https://laravel.com/rust), the Rust framework of the Laravel team, and to follow its guide. Read on 2026-12-06, the guide describes:

- a full-stack web framework on Axum and Tokio, with Inertia, React and Vite; Node.js is required to create and build a new app;
- an application database configured from `.env` (PostgreSQL by default, MySQL with the `database-mysql` feature);
- one binary that starts the HTTP server when run without arguments and runs a console command otherwise (`#[command("name")]`, typed clap arguments, `u8` exit codes, `app.command(...)` in tests);
- a beta: releases before 1.0 may break APIs and configuration;
- release builds left to CI or Laravel Cloud; cross-compilation is not covered in the pages read.

wpatrol has constraints the guide does not address:

- a **static Linux binary** (amd64, arm64) copied onto servers, with no runtime besides the kernel;
- **no listening socket**: it is a security tool, and a binary that serves HTTP by default widens the attack surface the README promises to keep small;
- **many databases discovered at run time**, one per WordPress site, with credentials read from each `wp-config.php` or `.env`, in read-only sessions; it has no database of its own;
- configuration in `/etc/wpatrol/config.yaml`, not in `.env`.

## Decision

Proposed on 2026-12-06; the maintainer decides after the spike.

1. **A spike answers five questions with a working proof each**, in `rust/spike/` (thrown away afterwards):
   1. a Laravel Rust app builds to a static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binary that runs on a minimal Linux image without Node.js, its assets or a `.env`;
   2. the binary never opens a listening socket: running it without arguments prints help and exits, and no command can start the server;
   3. a command can open a MySQL connection to a database chosen at run time (host, user, password, name from a parsed file), set the session read-only, run a `SELECT`, and close it, for several databases in one run, with no application database configured;
   4. configuration can come from a YAML file at a path given by a flag or `/etc/wpatrol/config.yaml`, with no `.env` and no `APP_KEY`;
   5. the stripped binary size and cold start time are recorded and compared with the Go binary.
2. **If all five pass, Laravel Rust is the framework**: console commands for the CLI, its testing helpers for command tests, its conventions for layout. Its web, Inertia, session, queue and app-database features stay unused.
3. **If any fails, the port uses plain Rust crates** following the Laravel Rust layout and conventions where they apply to a CLI. The candidate crates are fixed by a new ADR at that point.

## Consequences

- No porting issue starts before this ADR is accepted or replaced; inventory, contracts and parity tests start at once, since they do not depend on the framework.
- Being a beta, Laravel Rust pins: `Cargo.lock` is committed and upgrades go through an issue that reruns all contracts.

## Rejected

- Deciding without a spike: the maintainer has no Rust experience, and the guide alone does not show whether the constraints can be met.
