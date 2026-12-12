<img src="docs/assets/frontera-horizontal.png" alt="Frontera" width="760">

# Frontera

**A remote access project built around clear sessions and visible control.**

Frontera is an early prototype for connecting people to computers. Today you can try a local browser lab with live video and input on a synthetic document. The project is exploring a managed support flow alongside an attended experience.

![A synthetic document in the Frontera managed-session prototype](docs/assets/synthetic-session.png)

*The screenshot shows a synthetic test document.*

## Try the local lab

You need Windows x64, Go 1.27.5, Node.js, npm and a current Chromium-based browser. From the repository root in PowerShell:

```powershell
Set-Location web
npm.cmd ci
npm.cmd run build
Set-Location ..\server
go build -o ..\Frontera-Lab.exe .
Set-Location ..
.\Frontera-Lab.exe
```

Open the local address printed by the program. Create a session, open the test host and technician tabs, then request and accept access. Try typing and scrolling in the synthetic document. Select **Stop session** when finished and close the lab with Ctrl+C. [The local lab guide](LAB.md) explains the controls and connection options.

The lab is for a trusted test computer. It does not authenticate real users or establish tenant isolation. Keep it local and use synthetic data.

## What works today

- The browser lab uses WebRTC for video and input, with direct and local relay test routes.
- Participants can see session state and stop a session. A confirmed stop requires a host receipt. Without it, the result is unconfirmed.
- A separate managed prototype exercises device proof, short-lived authorization and live browser video and input against a synthetic document in an isolated fixture.
- A separate attended Windows helper has been explored in controlled testing. Native stop, full hardware acceptance and managed Windows desktop control remain unverified.

Frontera is not ready for production or customer use. Private source includes a relay viewer and a Windows foreground status peer with an accessible Stop control. That status-only mode does not share a screen. The managed Windows path remains incomplete and has not been released. There is no employee work-from-home release or production managed pilot.

## How it fits together

The Go service handles session signaling and short-lived session state. Browser peers exchange media and input over WebRTC. The managed prototype adds a private broker, current authorization checks and signed device challenges. The test host displays a synthetic document. The attended Windows helper is a separate experiment.

## Where we are headed

- Complete and validate the visible Windows host, including stop and recovery behavior.
- Connect managed authorization to a real device lifecycle and verify it across independent test machines.
- Qualify private relay, deployment, updates and rollback before any pilot.
- Develop employee access as a separate authorization path.

If this direction interests you, **star the repository** to follow its progress. Contributions are welcome in test coverage, accessibility, documentation and platform research. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) first. Licensing and contribution terms are not yet specified. Ask before relying on rights to reuse or distribute the code.


For the prior local build, native helper and opt-in paired test reference, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
