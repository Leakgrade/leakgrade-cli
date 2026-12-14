# How code is shaped

Two things a reviewer checks on every pull request: that the change is in small
modules, and that objects are made in a plain, testable way. The flow is in [CONTRIBUTING.md](../../CONTRIBUTING.md).

These rules shape the change you are already making. They are not a licence to
rework code the ticket does not name.

## Small modules, no large files

- **A new source file stays under 400 lines.** Tests, fixtures, generated files
  and data tables are not counted, but a test file covers one subject.
- **A file already over 600 lines does not grow.** New logic goes in a new
  module beside it. Make the file a directory module (`git mv foo.rs foo/mod.rs`) and add
  `foo/<feature>.rs`; a child module reaches the parent's private items through
  `super::`, so nothing has to become `pub`.
- **One module, one job.** If the sentence that describes it needs "and", it
  is two modules.
- **A helper lives beside the code it serves.** No `utils`, `helpers` or
  `common` file that collects unrelated things.
- **A function over about 60 lines** usually hides a step that deserves a
  name. Take it out.
- **Splitting an old large file is its own ticket**, labelled `size:M` or
  `size:L`, with no change in behaviour. Never do it inside another change.

## Making objects

Use the simplest of these that fits, in this order.

1. **A constructor.** `new`, or `from_*` when it is made from something (`from_env`, `from_bytes`). It returns a value that is ready to use,
   or an error. No half-made object and no `init()` to call afterwards.
2. **A builder**, when a type has more than about four optional settings, or
   settings that must be checked together. The checks run once, in `build()`,
   which returns the value or an error. A type with two fields does not need
   one.
3. **A factory with a registry**, when the caller picks one of several
   implementations by a key: a file format, a rule id, a scanner name. One
   place maps the key to the constructor. A new variant is one new module and
   one line in that place, with no `if kind == ...` chain anywhere else.
4. **Dependencies passed in.** A client, a clock, a lookup or a registry is an
   argument, never a global. Configuration is read once at the edge (`main`,
   the request handler) and passed down. This is what lets a test use a
   stand-in.

Not used unless the ticket names the need: singletons and other global mutable
state, abstract factories, prototypes, and a pattern added for a single
implementation "for later".

**Test data** is made by a small helper with defaults (`a_finding(severity=...)`),
not by copying a large literal into each test.

## In this repository

- **Arguments parsed once:** `src/args.rs` turns the command line into one
  value; `src/api.rs` and `src/result.rs` take what they need as arguments.
- **The token** is read from the environment in one place and passed down. It
  is never an argument on the command line and never a global.
