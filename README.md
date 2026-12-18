# VAPT Console

VAPT Console matches software inventory against local vulnerability feeds and helps administrators review findings, track changes and export reports. This private preview is intended for systems you own or have permission to assess.

## First run

Use Node.js 24 and npm. Windows is the primary environment for collection and security audit features. Choose storage before creating the first account.

```sh
npm ci --ignore-scripts
npm run admin
npm start
```

Open [the console](http://127.0.0.1:8090/login). Sign in with the local administrator you created. There is no default password. Open **Feeds** to update or import a verified bundle before reviewing inventory. Check **Administration → Console health** for snapshot age. A recent snapshot does not guarantee that every source was refreshed. Review coverage warnings before interpreting zero findings.

Use **Administration** for additional local administrators. Existing accounts retain administrator rights. New web accounts default to Viewer (read access). Analysts may also submit reviews. Auditors may also read the activity log at /api/audit. Administrators manage accounts and configuration. API tokens are separate service credentials. To reset a password with the console stopped, run `npm run admin -- --reset USERNAME`.

## Optional two-factor login

Stop the console. Run `npm run admin -- --mfa USERNAME` privately, add the displayed key to an authenticator and confirm a code. Wait for the next code before signing in. Protect and back up data/authenticator.key separately. For offline recovery use `npm run admin -- --remove-mfa USERNAME` on the host.

## Storage

- Downloaded feeds and regional advisory datasets stay in SQLite under the data directory.
- With no database settings the application creates `data/app.sqlite` on first use. This includes assets, jobs, findings, reviews, schedules, account hashes and version claims.
- For experimental SQL Server storage, copy `.env.example` to `.env` and set all four fields. Use an existing dedicated database with a trusted TLS certificate and permission to initialize the schema. The application creates `vapt_console.records` and `vapt_console.state`. Incomplete configuration or connection failure stops startup.
- SQL Server stores JSON rows with a revision counter. SQLite reconstructs the working tables in memory at startup. Allow memory for the full record set and startup copies. Use one writer only. Stop the service before CLI account changes. Restart after any SQL write failure. This adapter has simulated persistence tests and still needs live SQL Server testing.
- Switching storage starts a separate dataset. There is no automatic migration. Settings, logs, audit report files and exports remain local. Keep the data directory and database backups private.

## Project layout

| Directory | Responsibility |
| --- | --- |
| app/config | Product identities and feed definitions |
| app/lib/feeds and app/lib/match | Feed processing and local matching |
| app/lib/storage | Database selection and SQL persistence |
| app/lib/dashboards | Dashboard visibility and asset selection |
| app/lib/security | Console security audit and reports |
| app/lib/scan | Inventory jobs, coverage and matching workers |
| app/web | Browser interface |
| tests | Synthetic fixtures and regression tests |

The deep-scan integration is optional and disabled by default. The separate engine is not included. Its existing API names are retained for compatibility. The bridge requires an administrator session, a shared key and a loopback destination. Legacy approval rules are not imported. Approving a version claim does not silently remove matching findings.

## Development

Run `npm test` with loopback permitted. Use synthetic fixtures. Include a regression test when changing storage, matching or access controls. Keep credentials, real inventories, reports and customer identifiers out of commits. See [security guidance](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party packages and downloaded datasets retain their respective terms.

## Guided setup and Docker

For a new native installation, use `npm run setup` instead of `npm run admin` to choose manual or automatic feed updates and create the first administrator. Configure storage before setup.

For Docker, run these commands from the checkout in an interactive terminal.

```sh
docker compose build
docker compose run --rm console npm run setup
docker compose up -d --wait
```

Open http://127.0.0.1:8090/login. The published port is loopback only. Set VAPT_PORT to use another host port. The container uses a named volume for /data. Stop it with `docker compose down` and retain the volume. Windows credential storage and Windows host checks require a native Windows installation. A container audit describes the container, not its host.

## Backup and recovery

In SQLite mode use `npm run backup -- /private/path/records.sqlite`. Protect these files as secrets. Back up settings and authenticator.key separately. Feed snapshots, exports and logs are outside the record backup. For SQL Server use native database backup tools.

To restore, stop the service and set VC_DATA_DIR to a fresh directory. Run `npm run restore -- /private/path/records.sqlite`, restore the associated settings and authenticator key, then start the service. Restore checks integrity and refuses to replace existing records. Use only trusted backups. For Docker run these commands with a private backup directory mounted into a one-off container.

## Integrations

See the [OpenAPI description](docs/openapi.json) for the session-based integration endpoints. Administrators can import CycloneDX 1.x and SPDX 2.x JSON under Admin. Each successful import replaces the shared component inventory, up to 2 MB and 5,000 components. Download the existing inventory before replacing it. Imports keep names, groups, versions and package URLs. They do not retain original documents, run scans or send data to an external service. The digest identifies the normalized component list in input order.

## Project information

[Release notes](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contribution guide](CONTRIBUTING.md) · [Release checks](docs/release-checklist.md)

The original preview contained a legacy viewer link with a fixed token. It was removed from the current branch. If an old viewer still uses it, retire that token before connecting the viewer to any system.
