# Private Ubuntu VM lab

This procedure runs the synthetic browser lab on the private Ubuntu 24.04 amd64 VM using the `frontera-01` SSH alias. The operator uses browser tabs on the same Windows PC as the SSH connection. The session uses a direct connection and no relay. It does not install a service, expose the lab externally, connect to Cloudflare or share a real desktop. Do not use it for customer work. The separate local Windows lab may remain running.

Use the supplied `Frontera-Ubuntu-Lab-amd64.tar.gz`. Its top-level `Frontera-Ubuntu-Lab` folder contains `frontera-lab`, `web/dist/index.html`, `web/dist/main.js`, `web/dist/style.css`, `licenses/` and this guide. No installation or sudo is needed on the VM. Use an already verified SSH host key. If SSH reports an unknown or changed host key, stop and verify it through a trusted channel before continuing.

## Copy and check the archive

In Windows PowerShell, change to the folder containing the archive. Record its SHA256 hash.

```powershell
(Get-FileHash -Algorithm SHA256 .\Frontera-Ubuntu-Lab-amd64.tar.gz).Hash
```

Create a new private directory on the VM and record the exact path printed. This creates a fresh directory for this run.

```powershell
ssh frontera-01 'mktemp -d /tmp/frontera-lab.XXXXXXXX'
```

In every command below, replace `/tmp/frontera-lab.XXXXXXXX` with the exact path printed for this run. Never reuse or overwrite an existing folder. Copy the archive to that directory.

```powershell
scp .\Frontera-Ubuntu-Lab-amd64.tar.gz frontera-01:/tmp/frontera-lab.XXXXXXXX/
```

Check the remote SHA256 and compare it with the local hash. Continue only if they match.

```powershell
ssh frontera-01 'sha256sum /tmp/frontera-lab.XXXXXXXX/Frontera-Ubuntu-Lab-amd64.tar.gz'
```

## Run the lab

Open a normal Windows PowerShell terminal and connect with the local port forward. If port 47163 is unavailable or forwarding fails, stop and resolve that conflict before continuing.

```powershell
ssh -L 127.0.0.1:47163:127.0.0.1:47163 -o ExitOnForwardFailure=yes frontera-01
```

In the SSH terminal, extract the trusted archive under the new private directory and enter its top-level folder. Replace the directory placeholder with the exact path recorded above.

```sh
tar -xzf /tmp/frontera-lab.XXXXXXXX/Frontera-Ubuntu-Lab-amd64.tar.gz -C /tmp/frontera-lab.XXXXXXXX
```

```sh
cd /tmp/frontera-lab.XXXXXXXX/Frontera-Ubuntu-Lab
```

Restore the executable permission if needed.

```sh
chmod u+x ./frontera-lab
```

Run the lab in the foreground and keep the SSH terminal open.

```sh
./frontera-lab -listen 127.0.0.1:47163 -test-turn=false
```

On the same Windows PC, open [http://127.0.0.1:47163](http://127.0.0.1:47163) in Edge or Chrome. Choose **Direct connection** and **Create session**. Open **Open test host** and **Open technician view**. In the technician tab select **Request access**, then select **Accept access** in the test host tab. Complete the invitation and initial connection within two minutes. Use the synthetic document to try typing and scrolling. Escape releases controls. Select **Stop session** in either tab and check the confirmed or unconfirmed end status.

## Stop and clean up

Press Ctrl+C in the SSH terminal to stop the foreground lab, then exit the SSH session.

```sh
exit
```

In Windows PowerShell, inspect the full contents of the exact generated directory before removing it. Replace the placeholder with the recorded path for this run and confirm it is the private directory you created and contains only files from this run.

```powershell
ssh frontera-01 'ls -laR -- /tmp/frontera-lab.XXXXXXXX'
```

Remove only that directory and its contents.

```powershell
ssh frontera-01 'rm -r -- /tmp/frontera-lab.XXXXXXXX'
```

Verify that the same path is gone. A successful check prints `removed`.

```powershell
ssh frontera-01 'test ! -e /tmp/frontera-lab.XXXXXXXX && echo removed'
```