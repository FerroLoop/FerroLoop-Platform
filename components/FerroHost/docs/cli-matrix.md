# Linux vendor CLI matrix

From the FerroLoop Platform root, run the offline tests and sample the installed binaries.

```sh
cargo test --locked --manifest-path components/FerroHost/Cargo.toml -p ferrohost-adapter-registry --all-targets
cargo run -q --locked --manifest-path components/FerroHost/Cargo.toml -p ferrohost-adapter-registry --example cli_matrix -- --installed
```

Use `--fixtures` in place of `--installed` to replay the [sanitized help excerpts](../registry/examples/cli_matrix/fixtures/)
without starting any vendor CLI. Both modes print TSV. The [recorded Linux sample](cli-matrix.tsv)
identifies the versions and checks. A row marked `matched` means the version, usage line,
selected declarations and selected value markers agree. The exit code is 0 when all checks
match, 1 on drift or an unavailable probe, and 2 for invalid arguments.

The installed check selects each Doctor's binary name from absolute directories on `PATH`.
It uses the adapter's update policy, a disposable home, an empty working directory apart
from scratch space, closed stdin, a five-second deadline for each command and a
128 KiB output limit. The deadline includes output capture and process exit. It requests
only version and help. A version mismatch skips that
vendor's help commands. A changed flag affects the rows that depend on it. Additional
options and prose changes outside the selected markers are ignored.

## Evidence limits

These checks never qualify a live session or change the runtime's operation policy.

- Antigravity advertises ACP. Its public help does not document FerroWire's
  `agentapi send-message` route. Delivery there remains unverified.
- Codex queue help says a resume failure can still yield success. Queue acceptance
  cannot establish delivery or resumption. The approval help lists `on-request` and
  `never` and leaves `untrusted` unverified.
- Claude's `--remote-control [name]` takes an optional value. The signature check
  detects a change in arity. Prompt placement and resume identity need separate tests.

For a new release, review its version banner and help against the adapter's actual
arguments. Update the adapter's `CLI_SURFACE_VERSION`, the [inventory](../registry/examples/cli_matrix/inventory.rs)
and the corresponding excerpts together. Retain only usage, declaration columns and
selected value lists. Repeat the tests and replace the TSV with the installed run's stdout.

## Claude resume qualification remains open

The [standalone restart test](../../../crates/cli/tests/host_lifecycle.rs)
uses a simulated vendor process, a private Host and the real FerroWire
`SessionStart` hook. The direct CLI holds the registry's exclusive assignment
guard through the startup watch. The hook needs shared access to register the
conversation, so the first restart returns `Resume pending exact native registration`
and releases the guard. Once the hook registers, an explicit retry reattaches to
the same replacement stream and preserves the conversation and hydration
generation. The fixture also checks that the CLI reports the version change once.

Live Claude qualification is deferred. It still needs to establish whether the
installed CLI completes its hook within its deadline and whether this retry
sequence works with a live conversation. A pending result alone gives no proof
of registration or delivery.
