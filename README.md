<img src="docs/assets/frontera-horizontal.png" alt="Frontera" width="760">

# Frontera

**A remote access project built around clear sessions and visible control.**

Frontera supports a private Windows pilot through Milepost v2. An approved technician can follow the Windows desktop, lock screen and sign-in screen on the selected computer. RustDesk remains the normal way to connect. The browser lab below uses a synthetic document.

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

## Private Windows pilot

[Managed access](MILEPOST-ACCESS.md) requires an existing enrollment, current staff access, standing approval and the specific computer and installed components approved for Windows screen access. The Windows Agent, helper and media peer work with the staff viewer through the private relay. The 1.40.0 viewer and 1.35.0 PC support either upgrade order.

The right-edge desktop tab starts with **Stop** visible. On lock and sign-in screens only the technician can stop the session. A confirmed Stop requires a matching receipt from the computer. Follow the [installation and recovery checks](native/packaging/WINDOWS-PILOT.md) before using a new candidate. Broader rollout and employee access have separate acceptance requirements.

The local lab uses WebRTC. Its test invitations and synthetic document are independent of the managed pilot.

- Develop employee access as a separate authorization path.

If this direction interests you, **star the repository** to follow its progress. Contributions are welcome in test coverage, accessibility, documentation and platform research. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) first. Licensing and contribution terms are not yet specified. Ask before relying on rights to reuse or distribute the code.


For the prior local build, native helper and opt-in paired test reference, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
