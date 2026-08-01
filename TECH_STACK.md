# Technology Stack & Architecture — loophunter

This document provides a detailed overview of the technology stack, external crates, system libraries, and CI/CD pipelines powering **loophunter** (v1.4.1).

---

## 1. Core Language & Runtime

* **Language**: **Rust (2021 Edition)**
  * **Rationale**: High performance, memory safety, and thread-safe execution for detecting network routing loops and diagnostic probing.
* **Async Runtime**: [`tokio 1.35`](file:///home/gondim/projetos/loophunter/Cargo.toml#L7) (`features = ["full"]`)
  * **Usage**: Asynchronous execution for high-concurrency network socket probing and alert dispatching.

---

## 2. Low-Level Networking & Socket Management

* **Socket Options**: [`socket2 0.6`](file:///home/gondim/projetos/loophunter/Cargo.toml#L16)
  * **Usage**: Low-level socket configuration (such as TTL manipulation, custom socket timeouts, and raw socket options) to detect routing loops.
* **IP Network Utilities**: [`ipnetwork 0.20`](file:///home/gondim/projetos/loophunter/Cargo.toml#L10)
  * **Usage**: IPv4 and IPv6 CIDR block parsing and host range generation.
* **Randomization**: [`rand 0.8`](file:///home/gondim/projetos/loophunter/Cargo.toml#L14)
  * **Usage**: Random target selection and probe identifier generation.

---

## 3. Database & Local Storage

* **Embedded Database**: [`rusqlite 0.31`](file:///home/gondim/projetos/loophunter/Cargo.toml#L8) (`features = ["bundled"]`)
  * **Usage**: Bundled SQLite engine storing static routing loop signatures, historical scan results, and detected routing loop metrics.

---

## 4. Email Alerting & Notifications

* **SMTP Email Client**: [`lettre 0.11`](file:///home/gondim/projetos/loophunter/Cargo.toml#L11) (`features = ["tokio1", "tokio1-native-tls"]`)
  * **Usage**: Asynchronous SMTP notification engine to send instant email alerts when routing loops or forwarding anomalies are detected.

---

## 5. CLI & Configuration Layer

* **CLI Framework**: [`clap 4.4`](file:///home/gondim/projetos/loophunter/Cargo.toml#L9) (`features = ["derive"]`)
  * **Usage**: Subcommand parsing, target definition, and operation mode flags.
* **Terminal Output**: [`colored 2.0`](file:///home/gondim/projetos/loophunter/Cargo.toml#L15)
  * **Usage**: Color-coded terminal alerts and diagnostic status formatting.
* **Configuration Deserialization**: [`toml 0.8`](file:///home/gondim/projetos/loophunter/Cargo.toml#L13) and [`serde 1.0`](file:///home/gondim/projetos/loophunter/Cargo.toml#L12)
  * **Usage**: Reading scan targets and SMTP settings from `config.toml`.

---

## 6. Multi-Platform CI/CD Infrastructure & Code Mirroring

* **GitHub Actions Workflows**:
  * **Continuous Integration (`ci.yml`)**: Automated builds (`cargo check`, `cargo test`) on pull requests and pushes.
  * **Continuous Delivery (`release.yml`)**: Automated multi-target builds on release tags.
* **Codeberg Pipeline (`.woodpecker.yml`)**:
  * **Woodpecker CI**: Automated testing (`cargo test`) and standalone Linux release packaging (`loophunter-<tag>-x86_64-unknown-linux-gnu.tar.gz`) integrated directly with Codeberg Releases via `woodpeckerci/plugin-release`.
