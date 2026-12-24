# leakgrade-cli

Send captures of your signed-in app to [Leakgrade](https://leakgrade.com) from CI, and fail the build when a run adds a finding you care about.

Your end-to-end tests already sign in to your app. Record what they do as a HAR file, one per test account, and Leakgrade checks the signed-in part of your app on every run: secrets in the traffic, session tokens, cookie flags, the sign-in flow and, with two accounts, whether one account can reach the other's data.

You need a Leakgrade plan with session scans (Solo and up) and an API token from your [account page](https://leakgrade.com/account). Full guide: [Send captures from CI](https://leakgrade.com/docs/captures-from-ci).

## GitHub Action

```yaml
- name: End-to-end tests (record captures/a.har and captures/b.har)
  run: npx playwright test

- uses: Leakgrade/leakgrade-cli@v1
  with:
    token: ${{ secrets.LEAKGRADE_TOKEN }}
    app: app.example.com
    captures: captures/a.har captures/b.har
    names: Alice,Bob
    fail-on: cross-account
```

| Input | Default | |
|---|---|---|
| `token` | | API token, from a secret |
| `app` | | Your app's address |
| `captures` | | One HAR file, or two (one per account), separated by spaces |
| `names` | | Two account names, comma-separated, shown in the report |
| `fail-on` | `none` | `none`, `new`, `high`, `critical` or `cross-account` |
| `wait` | `true` | Wait for the scan and write the job summary |
| `delete` | `true` | Delete the capture files after the upload |
| `timeout` | `600` | Seconds to wait for the scan |

Outputs: `scan-id`, `report`, `grade`.

This tool was called Keelscan (`Keelscan/keelscan-cli`, binary `keelscan`, `KEELSCAN_TOKEN`); that repository is archived. Write `uses: Leakgrade/leakgrade-cli@v1` and name your secret `LEAKGRADE_TOKEN`.

The action downloads the release binary for the runner (Linux and macOS, x64 and arm64), checks it against the release's `SHA256SUMS` and verifies its build provenance with `gh attestation verify` before running it.

## Command line

Download a binary from [Releases](https://github.com/Leakgrade/leakgrade-cli/releases), or build it with `cargo build --release`.

```sh
export LEAKGRADE_TOKEN=...   # from a CI secret; never passed as an argument
leakgrade upload captures/a.har captures/b.har --app app.example.com \
  --names Alice,Bob --wait --fail-on cross-account --delete
```

Exit codes: `0` done, `1` the scan added a finding that matches `--fail-on`, `2` an error.

"New" means not in your previous capture of the same app. On the first capture of an app every finding counts as new. Rules you set aside as "Not an issue" never fail the build.

## The scope of a bug bounty program

`leakgrade scope` reads a program on HackerOne or Intigriti with your own API token and writes its scope to a file: the hosts it allows and the hosts and paths it excludes.

```sh
export INTIGRITI_TOKEN=...   # or HACKERONE_USER and HACKERONE_TOKEN
leakgrade scope intigriti example-program --out scope.json
```

- **Out of scope always wins**, also under a wildcard.
- What the file cannot hold is printed, so you can keep to it yourself: apps, address ranges, an asset limited to one path or port.
- Automated testing is off in the file. When the program's rules allow it, add `--automated 2` for at most 2 requests a second. The command refuses this when the program gives a lower limit, or when an exclusion does not fit in the file, such as one written as a sentence. Add the hosts and paths it means with `--deny /path/`, then confirm with `--exclusions-read`.
- Your token goes to that platform and nowhere else. Nothing is sent to Leakgrade, and no host in the scope gets a request.
- Only you can read the file. The name and scope of a private program are confidential: do not commit it.

The program's own rules come first. Read them before you test.

## What is sent

By `upload`: only the capture files you name, to `https://leakgrade.com/api/v1/captures`, with your token. Leakgrade keeps them in memory while it scans them and then deletes them; the report keeps the findings with secret values masked. A HAR holds your test accounts' sessions: use test accounts only, and do not keep captures as build artifacts.

## License

AGPL-3.0-only.
