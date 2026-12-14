Closes #<!-- issue number -->

<!-- This repository is public: no token, no capture file, no report link. -->

## What changed

<!-- The change and why, in a few lines. -->

## What a user sees

<!-- A new or changed option, exit code, line of output, or input or output of the action. "Nothing" if nothing. -->

## How it was checked

<!-- Tick what you ran. Write "not run" and why beside what you did not. -->
- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] README updated, when what a user sees changed

## Shape of the change

<!-- docs/contributing/code.md -->
- [ ] One issue only, and nothing the issue does not name
- [ ] No new source file over 400 lines
- [ ] New logic is in its own module, beside the code it serves
- [ ] Objects are made by a constructor or a builder, with dependencies passed in; no new global state
