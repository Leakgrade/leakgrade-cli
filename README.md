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

## Read an app's JavaScript

`leakgrade js` lists what the scripts of an app call: the method, the path, the names of the parameters, and Supabase tables and functions. An app's scripts often name more than you clicked through. It also points at secrets in the scripts.

```sh
leakgrade js capture.har --scope scope.json
```

- It reads your captures (HAR, Burp XML or Caido JSON) on your computer and **sends nothing**, to the app or to Leakgrade.
- `--scope scope.json` reads only scripts from the hosts in a program's scope. Or name them with `--host app.example.com` or `--host "*.example.com"`. The hosts it left out are listed, because an app's own scripts can be on another host.
- `{}` in a path is a part that the script fills in, such as an id.
- Turn off the browser's cache before you capture. A cached script is not in the capture, and is listed as not read.
- Not read: scripts written inside an HTML page, and scripts that the page did not load while you captured.
- `--json` prints the result for other tools.

## Test inside a program's scope

`leakgrade run` finds out what an account, or nobody at all, may read. It takes your own captures of the app (HAR, Burp XML or Caido JSON), works out which reads were never tried by someone who should not see the data, and tries them.

```sh
export INTIGRITI_TOKEN=...
leakgrade run intigriti example-program capture.har --automated 2 --dry-run
```

`--dry-run` shows the tests and sends nothing. Leave it out to send them.

- The program's scope is read again for every run. When it cannot be read, or the program is closed, nothing is sent. The options and checks of `scope` apply, and `--automated` is required.
- Only `GET` and `HEAD` requests, only to hosts in scope, only over HTTPS. There is no option for anything that changes data. A `GET` can still have an effect in some apps, so look at the dry run first.
- When the program requires a header or a User-Agent, the run stops until you give it with `--header "Name: value"` or `--user-agent`. HackerOne has these only in the text of the policy, so read it.
- `--proxy 127.0.0.1:8080 --proxy-ca <file>` sends everything through your own proxy, such as Burp or Caido.
- Tests as a signed-in account use the logins that are in the captures. Record each of your test accounts in its own file, such as `alice.har` and `bob.har`, and give both: the dry run then shows which account sends what. Use your own test accounts only.
- A test on another account's object needs a capture in which that account creates the object. When the capture only shows the account changing it, the run holds the test back and names the object, because following a stranger looks the same. If it belongs to your own test account, add `--mine order/42`. Only reading an object gives no test.
- A login goes only to the host it was captured on, and `leakgrade` never shows it. Capture shortly before a run: a session that has ended cannot test anything.
- `--no-logins` sends only the tests without a login. To give a login yourself, use `--credentials logins.json`, with `{"<identity>": {"Cookie": "..."}}`.
- The answers are compared with your captures, on your computer. "TO CHECK FIRST" holds data that only the owner was shown, with the names of the fields. "TO CHECK" could not be decided. An answer without the owner's data, such as an error or an empty list, is listed apart.
- None of these is a verdict. The data may be public, and data that changed since the capture can look like something else. You decide.
- The files of a run, with a log of every request, go to a new directory that only you can open. `evidence.har` holds the logins that were sent.

Try it first on an app on your own computer: `leakgrade run lab http://localhost:3000 capture.har`.

`run` and `js` need the engine programs `keelscan`, `keelscan-active` and `keelscan-engine`, which are not published. `leakgrade` looks for them in the directory `LEAKGRADE_ENGINE`, or on `PATH`.

## What is sent

By `upload`: only the capture files you name, to `https://leakgrade.com/api/v1/captures`, with your token. Leakgrade keeps them in memory while it scans them and then deletes them; the report keeps the findings with secret values masked. A HAR holds your test accounts' sessions: use test accounts only, and do not keep captures as build artifacts.

By `js`: nothing.

By `run`: the tests, to the hosts in scope. Your platform token goes to that platform only. Nothing is sent to Leakgrade.

## License

AGPL-3.0-only.
