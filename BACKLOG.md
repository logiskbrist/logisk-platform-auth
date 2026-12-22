# Backlog

## Open

### Allow @azure/msal-node 7
- **Found:** 2026-12-21, while fixing handoff on prod
- **Where:** `package.json` (`peerDependencies`)
- **Severity:** risk
- **What:** The peer range stops at `^5`, which app repos report as affected by GHSA-xcx6-jx8p-x3h5 (fixed in 7.1.0). Apps have to override the range to upgrade.
- **Suggested fix:** Add `^7.1.0` to the range and test the login flow against it.

## Done
