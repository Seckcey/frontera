# Contributing

Thanks for helping improve Frontera. Windows access is in a private pilot. Please discuss substantial changes in an issue before investing in implementation, and keep reports free of customer data, credentials and private infrastructure details.

Useful contributions include accessibility review, focused regression tests, clearer setup instructions and reproducible reports from isolated synthetic labs. Describe the behavior, platform, steps to reproduce and expected result. Include screenshots only when they contain synthetic data.

Run the relevant checks for your change and report what you ran. The browser suite is `npm.cmd test` in `web` on Windows. The Go suite is `go test ./...` in `server`. See [LAB.md](LAB.md) for the local demo. Do not expose the lab to the internet or test against real customer devices.

A repository license and contribution terms have not yet been specified. Ask the maintainers before assuming permission to reuse, distribute or submit material under particular terms.
