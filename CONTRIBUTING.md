# Contributing to leakgrade-cli

Bug reports and suggestions are welcome as issues. Before sending a pull
request from outside the Leakgrade organization, open an issue first, so the
change is agreed before you write it.

**This repository is public.** Never paste an API token, a capture file (a HAR
holds signed-in sessions) or a report link in an issue, a pull request or a
commit. Security problems go by email to support@leakgrade.com, not in an issue.

## The flow

```
issue ─► branch + PR "Closes #N" ─► review ─► merge ─► release (a tag, by the maintainer)
```

1. **Open an issue** from a form: **Change** or **Bug**. Label it as
   [docs/contributing/labels.md](docs/contributing/labels.md) says.
2. **Branch from `main`** as `<issue-number>-<short-slug>`, for example `2-grammar`.
3. **Open a pull request** whose description starts `Closes #<issue-number>`.
4. **The maintainer merges.** No push to `main`.
5. **A release is a separate step**: the version in `Cargo.toml` and
   `LEAKGRADE_CLI_VERSION` in `action.yml` change together (CI checks that they
   agree), then the maintainer tags it.

## The parts of this guide

| File | What it holds |
|---|---|
| This file | The flow, the pull request rules, the checks |
| [docs/contributing/code.md](docs/contributing/code.md) | How code is shaped: small modules, no large files, how objects are made |
| [docs/contributing/labels.md](docs/contributing/labels.md) | Ticket labels, the same in every Leakgrade repository |
| `.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md` | The issue forms and what every pull request says |

## Pull request rules

- **One issue, one pull request.** Nothing the issue does not name: a rename,
  a reformat or a refactor is its own issue.
- **Small enough to review in one sitting.**
- **Tests come with the change.** A bug fix has a test that failed before it.
- **What a user sees is part of the interface**: an option, an exit code, a
  line of output, an input or output of the action. A change to one says so in
  the description and updates the README.
- **The shape rules hold** ([code.md](docs/contributing/code.md)).
- **Say what you did not check.**
- **No attribution lines**, no email address and no link to an agent session
  in a commit, a pull request or an issue.

## Checks

CI runs these on every pull request. The toolchain is pinned in
`rust-toolchain.toml`.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

It also fails when `action.yml` names a different version from `Cargo.toml`.
