# Ticket labels

The same label set is used in every Leakgrade repository, so a ticket reads the
same way wherever it is. A ticket gets **one type**, and where it helps one
priority, one size and one or more areas.

## Type (one)

| Label | For |
|---|---|
| `bug` | something is broken or behaves wrongly |
| `enhancement` | a feature, an improvement, a change of content |
| `documentation` | docs only |
| `ops` | server, deploy, CI, DNS, secrets |
| `security` | a weakness in our own code or setup. Reports from outside come by email, never as a public ticket |

## Priority (at most one)

| Label | Meaning |
|---|---|
| `P0` | production is broken or data is at risk: drop everything |
| `P1` | next up |
| `P2` | soon, after the P1s |
| `P3` | some day |

## Size (at most one)

| Label | Meaning |
|---|---|
| `size:S` | under half a day |
| `size:M` | about a day |
| `size:L` | more than a day. Split it if it can be split |

## State

| Label | Meaning |
|---|---|
| `blocked` | cannot move until something outside the ticket happens. The ticket says what, under a "Blocker" heading with the date. Take the label off when it clears |
| `human` | needs a decision or an action from the owner. Not for a coding agent |
| `agent-ready` | specified well enough for a coding agent to pick up: a clear "Done when" and no open question |

The board has three statuses (Todo, In Progress, Done). `blocked` is a label and
not a status, so a blocked ticket keeps the status it had.

## Area (one or more)

| Label | Part |
|---|---|
| `area:cli` | the `leakgrade` command |
| `area:action` | `action.yml` |
| `area:release` | the release workflow, checksums, provenance |
| `area:docs` | docs and contribution rules |

## Not used

GitHub's `duplicate`, `invalid`, `wontfix`, `question`, `help wanted` and
`good first issue` are left in place and not applied. Close a duplicate with a
link to the ticket it repeats.

## Adding a label

Add it to this file in the same pull request that first needs it, and create
it with `gh label create <name> -R Leakgrade/leakgrade-cli --color <hex> --description "<text>"`.
A type, priority, size or state label is added to every repository, so the set
stays the same.
