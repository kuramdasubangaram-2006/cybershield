(() => {
  const select = document.getElementById("cybershield-browser-device");
  const mapNode = document.getElementById("cybershield-browser-policy-map");
  if (!select || !mapNode) return;

  let policyMap = {};
  try {
    policyMap = JSON.parse(mapNode.textContent || "{}");
  } catch (_) {
    policyMap = {};
  }

  const storageKey = "cybershieldSelectedDeviceId";
  chrome.storage.local.get(storageKey, (stored) => {
    const saved = stored[storageKey];
    if (saved && [...select.options].some((option) => option.value === saved)) {
      select.value = saved;
    }
  });
  select.addEventListener("change", () => {
    chrome.storage.local.set({ [storageKey]: select.value });
  });

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type !== "CYBERSHIELD_READ_SELECTED_POLICY") return;
    const option = select.selectedOptions[0];
    sendResponse({
      deviceId: select.value,
      deviceName: option?.textContent?.trim() || "Selected device",
      domains: policyMap[select.value] || []
    });
    return true;
  });
})();
