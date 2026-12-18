# Private preview release checklist

## Per version

- Review the staged files and dependency changes. Confirm the package and lockfile versions agree.
- Install using Node 24, then run `npm test` and `npm audit --omit=dev`.
- Verify the repository is private. Push the tested commit and its version tag together.
- Confirm the remote branch and tag refer to the same commit at release time.

## Public release prerequisites

- Confirm source ownership and redistribution rights, including employer-derived code and bundled data.
- Review all Git history and rotate any previously embedded credentials. The early preview included a legacy viewer token. Keep that viewer disconnected.
- Validate the SQL adapter on a dedicated SQL Server instance with trusted TLS. Exercise cold restart, concurrent writer rejection, backup recovery, large inventories and network failure.
- Test representative synthetic inventories and realistic feed sizes, including missing evidence, expiry and historical reports.
- Validate the optional deep-scan service separately if its source becomes available. Exclude unsupported integrations from the advertised feature set.
- Test native Windows collection and the full local host audit in a dedicated authorized lab. Repeat the UI flow for each role.
- Confirm public release approval separately. A tag does not change repository visibility.
