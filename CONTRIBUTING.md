# Contributing

Use Node.js 24. Install the locked dependencies with `npm ci --ignore-scripts` and run `npm test`. Tests use synthetic inventories and loopback HTTP. Never point a test at a live database or reuse a production .env file.

## Changes

1. Create a branch from main. Describe the user-visible problem and expected behavior.
2. Include a regression test. For a migration, cover both upgrades and rollback. For a matching change, include affected and unaffected synthetic versions and explain confidence.
3. Run the suite and `git diff --check`. For UI changes, check keyboard navigation, narrow screens, empty data and restricted roles.
4. In the pull request, describe the test environment, known limitations and any upgrade or backup instructions.

Keep inventories, credentials, private hostnames, customer data and raw security reports out of issues and fixtures. Follow SECURITY.md for sensitive reports. Submit only work you have permission to share under Apache 2.0.
