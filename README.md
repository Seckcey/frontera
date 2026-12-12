<p align="center"><img src="docs/assets/frontera-horizontal.png" alt="Frontera" width="520"></p>

# Frontera · Attended remote support

Frontera is an early remote support prototype. On one computer, two browser tabs share a synthetic test document in a real WebRTC session. Developers can explore the Go signaling service, TypeScript browser viewer and separate experimental Windows helper.

**[Star Frontera](https://github.com/Seckcey/frontera)** to follow future releases and help shape the experience.

[Try the local lab](#try-the-local-browser-lab) | [Developer guide](docs/DEVELOPMENT.md)

## A clear view of the session

The host reviews the request and chooses whether to accept. During a session, both participants can see the connection status and use **Stop session**. The viewer also offers **Fit**, zoom and full screen.

![Technician view of an attended session with connection status, fit, zoom, full screen and Stop session controls above a synthetic test document](docs/assets/viewer-live.png)

<details>
<summary>See the host consent screen</summary>

![Test host viewing a synthetic access request with Accept access and Decline controls](docs/assets/host-consent.png)

</details>

The images show a synthetic document in a local lab. A confirmed stop requires a host receipt. When a receipt is unavailable, the result is unconfirmed.

## Try the local browser lab

Install Git, Go 1.27.5, Node.js and npm. Run the following in a terminal on Windows, macOS or Linux.

```sh
git clone https://github.com/Seckcey/frontera.git
cd frontera
cd web
npm ci
npm run build
cd ../server
go run . -web ../web/dist
```

1. Open the printed local address in a Chromium-based browser on the same computer.
2. On the controller page, choose **Direct connection** or **Local relay test**, then select **Create session**.
3. Select **Open test host** and **Open technician view** to open two more tabs.
4. Select **Request access** in the technician tab. Select **Accept access** or **Decline** in the host tab.
5. After accepting, type and scroll in the test document. Select **Stop session** in either tab and press Ctrl+C in the service terminal when finished.

On Windows PowerShell, use `npm.cmd` in place of `npm` if script execution settings block `npm.ps1`. The [developer guide](docs/DEVELOPMENT.md) covers tests, viewer controls and the separate Windows helper.

## What is here

- An attended browser experiment with live video and input for a synthetic document.
- Direct and loopback TURN test routes, one-use invitations and visible session status.
- A separate experimental Windows helper for an attended primary-display session.

This is an early prototype and is not ready for production or customer use. The browser lab does not authenticate real identities or establish tenant isolation. Use synthetic data on a trusted test computer and keep the local lab private. The Windows helper needs further validation, including native Stop and broader hardware acceptance.

## How it fits together

A Go service handles signaling and short-lived session state. Browser peers use WebRTC for media and input. A separate Windows helper uses WebView2 and DXGI for the attended desktop experiment. The browser lab and Windows helper have distinct test boundaries.

## Next steps

- Improve the clarity and accessibility of session status, controls and stop outcomes.
- Validate the Windows helper across hardware and session conditions.
- Continue testing connection reliability, relay behavior and recovery.

## Help shape Frontera

What makes a remote support session clear for both participants? Share a [workflow suggestion](https://github.com/Seckcey/frontera/issues/new?template=workflow-suggestion.md) or [session experience feedback](https://github.com/Seckcey/frontera/issues/new?template=session-feedback.md). See [contribution guidance](CONTRIBUTING.md) and [security reporting](SECURITY.md). Please use fictional examples and exclude sensitive information.
