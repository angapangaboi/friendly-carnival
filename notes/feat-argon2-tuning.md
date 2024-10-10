# feat/argon2-tuning

- spike: explore feasibility, no code yet
- draft: reuse existing Vault struct; new field probably opt-in
- cli: tentative subcommand name + short alias
- happy path: behaviour when the user already has a vault
- error: missing file / wrong password / serde failure
- tests: golden round-trip + one negative path
- error wording: keep messages lowercase, no panics
- open Qs: backwards compat? bump file format? telemetry?
- decision: park until master-rotate spike lands
- 83
- 75
- 45
- 67
- 69
- 82
- 84
- 123
