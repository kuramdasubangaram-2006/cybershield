const statusNode = document.getElementById("status");
const syncButton = document.getElementById("sync");
const FIRST_RULE_ID = 10000;
const RULE_LIMIT = 500;
const DASHBOARD_URL = "https://cybershield-kb.onrender.com/account/edr-xdr";

function cleanDomain(value) {
  if (typeof value !== "string") return null;
  let host = value.trim().toLowerCase().replace(/^https?:\/\//, "").split(/[/?#]/, 1)[0];
  host = host.replace(/:\d+$/, "").replace(/\.$/, "");
  if (!host || host.length > 253 || host.includes("*") || host.includes("@")) return null;
  try { host = new URL(`https://${host}`).hostname; } catch (_) { return null; }
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host)) return null;
  return host;
}

function originsFor(domains) {
  return domains.flatMap((domain) => [`http://*.${domain}/*`, `https://*.${domain}/*`]);
}

syncButton.addEventListener("click", async () => {
  syncButton.disabled = true;
  statusNode.textContent = "Reading the selected device policy…";
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url?.startsWith(DASHBOARD_URL)) {
      throw new Error("Open the CyberShield EDR/XDR dashboard in this tab, select a device, then try again.");
    }
    const policy = await chrome.tabs.sendMessage(tab.id, { type: "CYBERSHIELD_READ_SELECTED_POLICY" });
    if (!policy?.deviceId) throw new Error("Choose a device in the dashboard first.");
    const domains = [...new Set((policy.domains || []).map(cleanDomain).filter(Boolean))].slice(0, RULE_LIMIT);
    const requestedOrigins = originsFor(domains);
    if (requestedOrigins.length) {
      const granted = await chrome.permissions.request({ origins: requestedOrigins });
      if (!granted) throw new Error("Chrome permission was not granted. No blocking rules were changed.");
    }

    const old = await chrome.storage.local.get(["cybershieldRuleDomains", "cybershieldDeviceName"]);
    const oldOrigins = originsFor(old.cybershieldRuleDomains || []);
    const rules = domains.map((domain, index) => ({
      id: FIRST_RULE_ID + index,
      priority: 1,
      action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } },
      condition: { requestDomains: [domain], resourceTypes: ["main_frame"] }
    }));
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.filter((rule) => rule.id >= FIRST_RULE_ID && rule.id < FIRST_RULE_ID + RULE_LIMIT).map((rule) => rule.id);
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: rules });
    await chrome.storage.local.set({
      cybershieldRuleDomains: domains,
      cybershieldDeviceName: policy.deviceName || "Selected device",
      cybershieldDeviceId: String(policy.deviceId),
      cybershieldPolicySyncedAt: Date.now()
    });
    const obsoleteOrigins = oldOrigins.filter((origin) => !requestedOrigins.includes(origin));
    if (obsoleteOrigins.length) await chrome.permissions.remove({ origins: obsoleteOrigins });
    statusNode.textContent = domains.length
      ? `Synced ${domains.length} blocked website${domains.length === 1 ? "" : "s"} for ${policy.deviceName || "the selected device"}.`
      : `No blocked websites remain for ${policy.deviceName || "the selected device"}; previous browser rules were cleared.`;
  } catch (error) {
    statusNode.textContent = error?.message || "Could not sync the policy. Please try again.";
  } finally {
    syncButton.disabled = false;
  }
});
