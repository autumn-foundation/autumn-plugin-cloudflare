//! The tasks of this repository. Each CI step runs one of them.

use crate::{SELF_CHECK, Step, Task};

/// The specs of the `verus` task: files, or directories of `.rs` specs.
pub const VERUS_SPECS: &[&str] = &["verification/core.rs"];

/// The tasks, in the order of `cargo xtask list`.
pub const TASKS: &[Task] = &[
    Task {
        name: "fmt",
        about: "Check the format of each crate.",
        steps: &[Step::Cargo(&["fmt", "--all", "--", "--check"])],
    },
    Task {
        name: "clippy",
        about: "Lint each target with warnings denied.",
        steps: &[Step::Cargo(&[
            "clippy",
            "--locked",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ])],
    },
    Task {
        name: "self-check",
        about: "Lint and test the xtask crate: the task table and the CI guards.",
        steps: SELF_CHECK,
    },
    Task {
        name: "doc",
        about: "Build the API docs with warnings denied.",
        steps: &[Step::CmdEnv(
            "warnings",
            &[("RUSTDOCFLAGS", "-D")],
            &["cargo", "doc", "--locked", "--no-deps"],
        )],
    },
    Task {
        name: "test",
        about: "Run each test: unit, integration and doc tests.",
        steps: &[Step::Cargo(&["test", "--locked"])],
    },
    Task {
        name: "coverage",
        about: "Run the tests with coverage. Fail under 85% of the lines.",
        steps: &[Step::Cargo(&[
            "llvm-cov",
            "--locked",
            "--fail-under-lines",
            "85",
            "--summary-only",
        ])],
    },
    Task {
        name: "doctest",
        about: "Run the README and API doc examples. Coverage does not run them.",
        steps: &[Step::Cargo(&["test", "--locked", "--doc"])],
    },
    Task {
        name: "msrv",
        about: "Check each target on the MSRV toolchain (1.97.0).",
        steps: &[Step::Toolchain(
            "1.97.0",
            &["check", "--locked", "--all-targets"],
        )],
    },
    Task {
        name: "verus",
        about: "Build Verus at the pinned commit and verify the model of the pure core.",
        steps: &[Step::Run("verus", crate::verus::run)],
    },
    Task {
        name: "pre-commit",
        about: "Run fmt, clippy, doc and test. The git hook runs this task.",
        steps: &[
            Step::Task("fmt"),
            Step::Task("clippy"),
            Step::Task("doc"),
            Step::Task("test"),
        ],
    },
];

/// The tasks of `cargo xtask ci`, in the order of the CI jobs.
pub const CI: &[&str] = &[
    "fmt",
    "clippy",
    "self-check",
    "doc",
    "coverage",
    "doctest",
    "msrv",
    "verus",
];

/// The tasks that only run locally. CI does not run them.
pub const LOCAL: &[&str] = &["test", "pre-commit"];
