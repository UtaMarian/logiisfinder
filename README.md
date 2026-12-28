# IIS Log Finder

A Windows desktop app to import, search and analyse IIS logs. It works fully offline: it opens no network port, makes no network call and needs nothing else installed.

## Start

**Without installing:** extract `IISLogFinder-<version>-portable.zip` and run `IISLogFinder.exe`. Imported data stays in the `Data` folder next to the program. To remove the app, delete the folder.

**With the installer:** run `IISLogFinder-<version>-setup.exe`. It copies the program to Program Files and adds a Start menu entry. It adds no service, driver or firewall rule and does not change IIS. Data is stored in `%LOCALAPPDATA%\IISLogFinder` and is kept when you uninstall; delete that folder to remove it. Silent install: `setup.exe /VERYSILENT`.

Check the download with `Get-FileHash <file>` and compare it with `SHA256SUMS.txt`. The files are not code-signed, so Windows may show an "unknown publisher" warning.

Requires 64-bit Windows 10 version 1607, Windows Server 2016, or later, with the desktop (not Server Core).

## Use

1. **Import:** add files or folders (`.log`, `.zip`, `.gz`), or choose *Import this server's IIS logs* on a web server. Windows allows only administrators to read those logs, so the app offers to restart with those rights. Import again at any time: only new lines are added.
2. **Dashboard:** choose a site and period. Drag across the chart to zoom. Double-click a table row to see its requests.
3. **Search:** right-click a value to filter by it, exclude it, or follow a visitor.
4. **Error spikes** and **Security** list likely problems. Open a finding to see its requests.

**Light or dark:** use the button at the bottom left, or *Settings > Theme*. A new copy follows the Windows theme.

### Search syntax

| Type | Meaning |
|---|---|
| `404, 5xx` | Either one (comma = or) |
| `!404` | Not this value |
| `401.1`, `500-503` | Sub-status, range |
| `login` | Contains |
| `/api/*` | `*` and `?` match the whole value |
| `="exact text"` | Exactly this. `=""` means empty |
| `re:^/api/v\d+` | Regular expression |
| `10.1.`, `10.0.0.0/8` | IP prefix, IPv4 range |

Different boxes are combined with "and".

## Sites behind a WAF

Every request may show the WAF's address. In *Settings*, mark the site as behind a WAF and enter the WAF's addresses. The app then uses `X-Forwarded-For`, but only for connections from those addresses, because anyone can forge the header.

IIS must log that header first: *IIS Manager > site > Logging > Select Fields > Add Field*, source type *Request Header*, source `X-Forwarded-For`. The real address cannot be recovered for requests logged earlier. For those, the app groups requests by user agent and marks findings as lower confidence.

## What detection cannot see

- Form contents (POST bodies) are not in IIS logs.
- Requests blocked by the WAF never reach IIS.
- IIS does not record whether a form login succeeded. Add your login pages in *Settings* to improve brute-force detection.
- Findings are signs of an attack, not proof that it worked.

## Privacy

Cookies and authorization headers are never stored. Other log fields are, including IP addresses, user names and query strings. The data folder is readable only by you, administrators and the system, but it is not encrypted. Exports can mask addresses, user names and query values.

## Problems

- **Window is blank or drawn wrongly:** start with `IISLogFinder.exe --software-rendering`.
- **Errors** are written to `errors.txt` in the data folder.

## Build from source

`build.ps1` runs the tests and creates the ZIP and installer in `dist`. It needs the .NET 10 SDK, Inno Setup 6 for the installer, and internet access for the first build. `test.sh` runs only the tests, in parallel. `tools/Bench` generates logs and measures speed. `tools/make-icon.ps1` redraws the app icon from the logo in `Themes/Icons.xaml`.
