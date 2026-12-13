chrome.storage.local.get("cybershieldDeviceName", (stored) => {
  const node = document.getElementById("device-name");
  if (node && stored.cybershieldDeviceName) node.textContent = stored.cybershieldDeviceName;
});
