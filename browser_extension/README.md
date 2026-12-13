# CyberShield Chrome block notice

This small Chrome Manifest V3 extension shows a branded CyberShield page when a top-level navigation matches a hostname policy synced for the selected device. It uses Chrome's Declarative Net Request redirect feature; it does not decrypt HTTPS, inspect page contents, or block traffic outside this Chrome profile.

## Install

1. Download the ZIP from **CyberShield → Agent dashboard → CyberShield browser block page** and extract it.
2. In Chrome, open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked**, and select the extracted `cybershield-chrome-block-page` folder.
3. Open CyberShield's EDR/XDR dashboard, select the device corresponding to this browser, then open the extension and click **Sync selected policy**.
4. Allow Chrome's request for the blocked website hostnames. The extension asks for the policy domains only.

Sync again after changing a policy. This prototype handles top-level website navigation; it does not block embedded requests or other apps/browsers. A browser without this extension will continue showing its own generic connection error for OS-level hosts-file blocks.
