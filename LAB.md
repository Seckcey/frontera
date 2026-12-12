# Frontera local lab

This Windows x64 lab uses `Frontera-Lab.exe` and the `web/dist` folder beside it. It does not include or start the native Windows host. No Ubuntu VM packages are needed. Use Edge or Chrome on the same computer. The names and document are synthetic. Real identities are not verified yet. Do not use this lab for customers or expose it to the internet.

1. Double-click `Frontera-Lab.exe`. Keep its console window open. Open the local address shown there in the browser.
2. Under **Connection route**, choose **Direct connection** or **Local relay test**. The relay is a test TURN server on this computer. Select **Create session**.
3. Select **Open test host** and **Open technician view**. These open two session tabs. Keep the original setup page available. Open both links and complete approval and initial connection negotiation within two minutes. Each link can be used once.
4. In the technician tab, select **Request access**. In the test host tab, review the synthetic request and select **Accept access**, or select **Decline** to end it.
5. Keep both test tabs visible if possible. Once connected, the original setup page may be closed. In the technician tab, wait for the shared test document and verified route. Click the simulated document, type and scroll. Press Escape to release remote controls.
6. Select **Stop session** in either session tab. Check whether the end status says **Session ended · confirmed** or **Session ended · unconfirmed**. Close the session tabs. Press Ctrl+C in the lab console to stop the service and exit.

## Adjust the viewer

After the picture and route are verified, **Expand view** enlarges the picture in the page. **Full screen** uses the screen for the viewer. Select **Exit full screen** or press Escape to leave full screen. If full screen is unavailable, the view expands in the tab. **Fit** follows the available window size. **Zoom in** and **Zoom out** adjust the picture relative to fit, and local scrollbars move around a magnified picture. The mouse wheel over the focused picture scrolls the shared document.

Lab sessions end after 30 minutes at most. For the other route, return to the setup page, select **Start another session**, choose the route and repeat. If you closed the setup page, open the local address again. Invitations are one-use. If the local relay is unavailable, the relay choice is disabled. A confirmed lab stop reflects a test-host receipt. Native Windows shutdown still needs separate verification.
