document.addEventListener("DOMContentLoaded", () => {
  const linuxEventMeaning = {
    1001: "An SSH login was accepted. Check that the source address and time are expected.",
    1002: "An SSH login attempt was rejected. Repeated failures from one source can indicate password guessing.",
    1003: "A sudo privilege-elevation attempt failed authentication. Repeated failures may indicate credential guessing.",
    1004: "A command was run through sudo with elevated privileges. Command text is intentionally not collected.",
    1005: "A privileged sudo session opened. This does not show which commands were run.",
    1006: "A privileged sudo session closed.",
    1100: "Audit recorded a user authentication event; inspect the local audit record for its result.",
    1101: "Audit recorded account validation during an authentication flow.",
    1102: "Audit recorded a user-account management action.",
    1103: "Audit recorded credentials being acquired for a session or operation.",
    1104: "Audit recorded credentials being disposed of.",
    1105: "Audit recorded a user session starting.",
    1106: "Audit recorded a user session ending.",
    1107: "Audit recorded a user access-control event.",
    1108: "Audit recorded a password or authentication-token change.",
    1109: "Audit recorded an error related to a user operation.",
    1110: "Audit recorded credentials being refreshed.",
    1111: "Audit recorded a user-space system configuration change.",
    1112: "Audit recorded a user login event.",
    1113: "Audit recorded a user logout event.",
    1114: "Audit recorded creation of a user account.",
    1115: "Audit recorded deletion of a user account.",
    1116: "Audit recorded creation of a group.",
    1117: "Audit recorded deletion of a group.",
    1118: "Audit recorded a discretionary access-control check.",
    1119: "Audit recorded a group identity change.",
    1122: "Audit recorded a user-related SELinux access-control error.",
    1123: "Audit recorded a user command event; command contents are intentionally not collected.",
    1124: "Audit recorded a terminal input event; entered text is intentionally not collected.",
    1125: "Audit recorded a user identity change.",
    1126: "Audit recorded group authentication activity.",
    1127: "Audit recorded a mandatory access-control check.",
    1128: "Audit recorded an account lock event.",
    1129: "Audit recorded an account unlock event.",
    1135: "Audit recorded a service starting.",
    1136: "Audit recorded a service stopping.",
    1300: "Audit recorded a system-call event. It may be one part of a compound audit event.",
    1302: "Audit recorded a filesystem path associated with an audited operation.",
    1303: "Audit recorded inter-process communication activity.",
    1304: "Audit recorded a socket-related system-call event.",
    1305: "Audit recorded an audit configuration change.",
    1306: "Audit recorded socket address information for an audited operation.",
    1307: "Audit recorded the working directory associated with an audited operation.",
    1309: "Audit recorded program execution metadata; command contents are not uploaded.",
    1312: "Audit recorded a POSIX message-queue open operation.",
    1313: "Audit recorded POSIX message-queue send or receive activity.",
    1314: "Audit recorded a POSIX message-queue notification operation.",
    1315: "Audit recorded a POSIX message-queue attribute operation.",
    1316: "Audit recorded another kernel audit event.",
    1317: "Audit recorded a file-descriptor pair operation.",
    1318: "Audit recorded a process or task identity reference.",
    1319: "Audit recorded terminal-related activity.",
    1320: "Audit marked the end of a compound audit event; it is not a separate action by itself.",
    1321: "Audit recorded executable file capabilities.",
    1322: "Audit recorded a process capability change.",
    1323: "Audit recorded a memory-mapping operation.",
    1324: "Audit recorded a netfilter packet event.",
    1325: "Audit recorded a network-filter configuration event.",
    1326: "Audit recorded a seccomp security event.",
    1327: "Audit recorded process-title metadata; command contents are not uploaded.",
    1330: "Audit recorded a kernel-module event.",
    1400: "Audit recorded an access-control (AVC) event, commonly associated with SELinux policy decisions."
  };

  const panel = document.querySelector("[data-agent-dashboard]");
  if (!panel) return;

  const status = panel.querySelector("[data-agent-status]");
  const devicesBody = panel.querySelector("[data-agent-devices]");
  const healthSummary = panel.querySelector("[data-agent-health-summary]");
  const eventsBody = panel.querySelector("[data-agent-events]");
  const onlineValue = panel.querySelector("[data-agent-online]");
  const connectedValue = panel.querySelector("[data-agent-count]");
  const alertValue = panel.querySelector("[data-agent-alert-count]");
  const latestAlertPanel = panel.querySelector("[data-agent-latest-alert]");
  const latestAlertTitle = panel.querySelector("[data-agent-alert-title]");
  const latestAlertLevel = panel.querySelector("[data-agent-alert-level]");
  const latestAlertText = panel.querySelector("[data-agent-alert-text]");
  const latestAlertMeta = panel.querySelector("[data-agent-alert-meta]");
  const filterForm = panel.querySelector("[data-agent-filter-form]");
  const filterInput = panel.querySelector("[data-agent-filter]");
  const rangeSelect = panel.querySelector("[data-agent-time-range]");
  const clearFilter = panel.querySelector("[data-agent-clear-filter]");
  const eventsWrap = panel.querySelector("[data-agent-events-wrap]");
  const statsWrap = panel.querySelector("[data-agent-stats-wrap]");
  const statsBody = panel.querySelector("[data-agent-stats]");
  const statsHeading = panel.querySelector("[data-agent-stats-heading]");
  const donut = panel.querySelector("[data-severity-donut]");
  const severityTotal = panel.querySelector("[data-severity-total]");
  const severityLegend = panel.querySelector("[data-severity-legend]");
  const volumeChart = panel.querySelector("[data-volume-chart]");
  const platformTabs = panel.querySelector("[data-agent-platform-tabs]");
  const platformCaption = panel.querySelector("[data-agent-platform-caption]");
  let selectedPlatform = "all";
  let activeFilter = "";
  let refreshInProgress = false;
  const rangeLabels = { "1h": "last hour", "24h": "last 24 hours", "7d": "last 7 days", all: "all available events" };

  const cell = (row, value, className, fieldName) => {
    const element = document.createElement("td");
    if (className) element.className = className;
    if (fieldName) element.dataset.field = fieldName;
    element.textContent = value == null ? "" : String(value);
    row.append(element);
    return element;
  };

  const displayTime = (value) => {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  };

  const showMessage = (message) => {
    const row = document.createElement("tr");
    const messageCell = cell(row, message);
    messageCell.colSpan = panel.querySelector("thead tr")?.children.length || 6;
    eventsBody.replaceChildren(row);
  };

  const renderLatestAlert = (alert) => {
    latestAlertPanel.dataset.state = alert ? "alert" : "empty";
    if (!alert) {
      latestAlertTitle.textContent = "No alerts in the last 24 hours";
      latestAlertLevel.textContent = "—";
      latestAlertText.textContent = "New alerts appear here when the agent reports a configured suspicious event pattern.";
      latestAlertMeta.textContent = "";
      return;
    }
    latestAlertTitle.textContent = `${alert.event_name} · Event ID ${alert.event_id}`;
    latestAlertLevel.textContent = alert.alert_level;
    latestAlertText.textContent = alert.alert_text || "Review this event on the reporting device.";
    const techniqueIds = Array.isArray(alert.mitre_attack) ? alert.mitre_attack.map((item) => item.id).join(", ") : "";
    latestAlertMeta.textContent = `${alert.agent_name} · Source IP ${alert.source_ip} · ${displayTime(alert.event_time)}${techniqueIds ? ` · MITRE ATT&CK candidate: ${techniqueIds}` : ""}`;
  };

  const renderDeviceHealth = (devices) => {
    devicesBody.replaceChildren();
    if (!devices.length) {
      const row = document.createElement("tr");
      const message = cell(row, "No active agents for this platform.");
      message.colSpan = 9;
      devicesBody.append(row);
      healthSummary.textContent = "No active devices";
      healthSummary.dataset.state = "neutral";
      return;
    }
    let attentionCount = 0;
    devices.forEach((device) => {
      const row = document.createElement("tr");
      cell(row, device.name);
      cell(row, device.platform);
      cell(row, device.agent_version || "Not reported");
      const connection = cell(row, device.online ? "Online" : (device.last_seen_at ? "Offline" : "Not connected yet"));
      connection.className = device.online ? "agent-health-good" : "agent-health-warning";
      cell(row, device.last_seen_at ? displayTime(device.last_seen_at) : "Not received");
      cell(row, device.last_event_at ? displayTime(device.last_event_at) : "No events received");
      const freshness = cell(row, device.event_freshness);
      freshness.className = device.event_freshness_state === "recent" ? "agent-health-good" : "agent-health-warning";
      const sourcesCell = cell(row, "");
      const sources = Array.isArray(device.event_sources) ? device.event_sources : [];
      if (sources.length) {
        const list = document.createElement("ul");
        list.className = "agent-source-coverage-list";
        sources.forEach((source) => {
          const item = document.createElement("li");
          const received = source.last_received_at ? ` · last received ${displayTime(source.last_received_at)}` : "";
          item.textContent = `${source.channel}: ${source.event_count} event(s)${received}`;
          list.append(item);
        });
        sourcesCell.append(list);
      } else {
        sourcesCell.textContent = "No events received in the last 24 hours";
      }
      const diagnostic = cell(row, device.diagnostic);
      diagnostic.className = device.diagnostic_state === "good" ? "agent-health-good" : "agent-health-warning";
      if (device.diagnostic_state !== "good") attentionCount += 1;
      devicesBody.append(row);
    });
    healthSummary.textContent = attentionCount
      ? `${attentionCount} device(s) need review`
      : "All devices checking in with recent events";
    healthSummary.dataset.state = attentionCount ? "warning" : "good";
  };

  const renderEvents = (events, displayFields) => {
    statsWrap.hidden = true;
    eventsWrap.hidden = false;
    const selectedFields = Array.isArray(displayFields) ? new Set(displayFields) : null;
    panel.querySelectorAll("[data-field]").forEach((element) => {
      element.hidden = selectedFields ? !selectedFields.has(element.dataset.field) : false;
    });
    if (!events.length) {
      const platformLabel = { all: "agent", windows: "Windows agent", linux: "Linux agent", macos: "macOS agent" }[selectedPlatform];
      showMessage(activeFilter ? "No events match this query. Try changing the filter." : `No ${platformLabel} logs in this time range yet.`);
      return;
    }
    const rows = events.map((event) => {
      const row = document.createElement("tr");
      cell(row, event.agent_name, null, "device");
      if (Object.hasOwn(event, "account_email")) cell(row, event.account_email, null, "account_email");
      cell(row, event.platform || "Unknown", null, "platform");
      cell(row, event.event_id, null, "event_id");
      cell(row, event.log_source, null, "log_source");
      cell(row, event.record_id, null, "record_id");
      cell(row, event.event_name, null, "event_name");
      const linkedNetwork = event.network_context;
      cell(row, event.source_ip || "Not present", null, "source_ip");
      cell(row, event.source_port == null ? "Not present" : event.source_port, null, "source_port");
      const correlationLabel = "Correlated: ";
      const correlationTitle = linkedNetwork
        ? `Related firewall event ${linkedNetwork.event_id} (record ${linkedNetwork.record_id}); matched on ${linkedNetwork.basis}`
        : "";
      const destinationIpCell = cell(row, event.destination_ip || (linkedNetwork?.destination_ip ? `${correlationLabel}${linkedNetwork.destination_ip}` : "Not present"), null, "destination_ip");
      const destinationPortCell = cell(row, event.destination_port == null ? (linkedNetwork?.destination_port == null ? "Not present" : `${correlationLabel}${linkedNetwork.destination_port}`) : event.destination_port, null, "destination_port");
      const directionCell = cell(row, event.network_direction || (linkedNetwork?.network_direction ? `${correlationLabel}${linkedNetwork.network_direction}` : "Not present"), null, "network_direction");
      const protocolCell = cell(row, event.network_protocol || (linkedNetwork?.network_protocol ? `${correlationLabel}${linkedNetwork.network_protocol}` : "Not present"), null, "network_protocol");
      [destinationIpCell, destinationPortCell, directionCell, protocolCell].forEach((element) => {
        if (correlationTitle) element.title = correlationTitle;
      });
      const alertLevel = event.alert_level || "Info";
      const severity = cell(row, alertLevel, null, "alert_level");
      if (["Critical", "High", "Medium", "Low", "Info"].includes(alertLevel)) {
        severity.classList.add("agent-severity", `agent-severity-${alertLevel.toLowerCase()}`);
      }
      severity.title = alertLevel === "Info" && !event.alert_text ? "No alert rule matched; displayed as Info." : (event.alert_text || "");
      const mappingCell = cell(row, "", null, "mitre_attack");
      if (Array.isArray(event.mitre_attack) && event.mitre_attack.length) {
        event.mitre_attack.forEach((mapping, index) => {
          if (index) mappingCell.append(document.createTextNode(" · "));
          const link = document.createElement("a");
          link.href = mapping.url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = `${mapping.id} ${mapping.name}`;
          link.title = `${mapping.tactic}. Candidate mapping; verify the source evidence.`;
          mappingCell.append(link);
        });
      } else {
        mappingCell.textContent = "No mapping";
        mappingCell.title = "No evidence-based ATT&CK mapping is configured for this event.";
      }
      cell(row, displayTime(event.event_time), null, "event_time");
      const detailsCell = cell(row, "", null, "details");
      const details = document.createElement("details");
      details.className = "agent-event-details";
      const summary = document.createElement("summary");
      summary.textContent = "View";
      const detailText = document.createElement("p");
      const baseDetail = alertLevel === "Info" && !event.alert_text
        ? "No alert rule matched; displayed as Info. This is not a safety verdict."
        : (event.alert_text || "Review this event in the source operating system logs.");
      const explanation = String(event.platform || "").toLowerCase() === "linux"
        ? linuxEventMeaning[event.event_id]
        : "";
      const linkedDetail = linkedNetwork
        ? ` Related firewall evidence: event ${linkedNetwork.event_id} (${linkedNetwork.event_name}), record ${linkedNetwork.record_id}. Matched by device, source IP, source port, and a 30-second time window; correlated values are shown in the network columns.`
        : "";
      const mappingDetail = Array.isArray(event.mitre_attack) && event.mitre_attack.length
        ? ` Potential MITRE ATT&CK mapping: ${event.mitre_attack.map((item) => `${item.id} ${item.name} (${item.tactic})`).join("; ")}. This is a candidate classification, not confirmation of adversary activity.`
        : " No evidence-based MITRE ATT&CK mapping is configured for this event.";
      detailText.textContent = explanation
        ? `${explanation}${event.alert_text ? ` Review: ${event.alert_text}` : " This event alone is not a threat verdict."}${mappingDetail}${linkedDetail}`
        : `${baseDetail}${mappingDetail}${linkedDetail}`;
      details.append(summary, detailText);
      detailsCell.append(details);
      return row;
    });
    eventsBody.replaceChildren(...rows);
  };

  const renderStats = (stats, fieldName) => {
    eventsWrap.hidden = true;
    statsWrap.hidden = false;
    statsHeading.textContent = `${fieldName || "Group"} (grouped results)`;
    if (!stats.length) {
      const row = document.createElement("tr");
      const empty = cell(row, "No matching results");
      empty.colSpan = 2;
      statsBody.replaceChildren(row);
      return;
    }
    const rows = stats.map((item) => {
      const row = document.createElement("tr");
      cell(row, item.group_value);
      cell(row, item.count);
      return row;
    });
    statsBody.replaceChildren(...rows);
  };

  const renderCharts = (events) => {
    const labels = ["Critical", "High", "Medium", "Low", "Info"];
    const colors = { Critical: "#ff4d79", High: "#ff9b4a", Medium: "#ffd166", Low: "#36c9b0", Info: "#45b8ff" };
    const counts = Object.fromEntries(labels.map((label) => [label, 0]));
    events.forEach((event) => {
      const level = String(event.alert_level || "").toLowerCase();
      const matched = labels.find((label) => label.toLowerCase() === level);
      counts[matched || "Info"] += 1;
    });
    const total = events.length;
    severityTotal.textContent = String(total);
    if (total) {
      let cursor = 0;
      const stops = labels.map((label) => {
        const start = cursor;
        cursor += counts[label] * 100 / total;
        return `${colors[label]} ${start}% ${cursor}%`;
      });
      donut.style.background = `conic-gradient(${stops.join(",")})`;
    } else donut.style.background = "conic-gradient(#233b58 0 100%)";
    severityLegend.replaceChildren(...labels.map((label) => {
      const item = document.createElement("li");
      const dot = document.createElement("i");
      dot.style.background = colors[label];
      const name = document.createElement("span");
      name.textContent = label;
      const value = document.createElement("strong");
      value.textContent = String(counts[label]);
      item.append(dot, name, value);
      return item;
    }));

    const slots = 8;
    const buckets = Array(slots).fill(0);
    const now = Date.now();
    const rangeMs = ({ "1h": 3600000, "24h": 86400000, "7d": 604800000 })[rangeSelect.value];
    if (rangeMs) events.forEach((event) => {
      const time = new Date(event.event_time).getTime();
      if (Number.isFinite(time) && time <= now && time >= now - rangeMs) {
        const index = Math.min(slots - 1, Math.floor(((time - (now - rangeMs)) / rangeMs) * slots));
        buckets[index] += 1;
      }
    });
    const max = Math.max(1, ...buckets);
    const bars = buckets.map((count, index) => {
      const height = Math.max(3, count / max * 100);
      return `<div class="agent-volume-slot" title="${count} event(s)"><span style="height:${height}%"></span><small>${index + 1}</small></div>`;
    }).join("");
    volumeChart.innerHTML = `<div class="agent-volume-bars">${bars}</div><div class="agent-volume-axis"><span>Earlier</span><span>Now</span></div><small class="agent-chart-note">${total ? `Using ${total} matching event(s) returned by the selected filter; feed shows up to 2,000.` : "No matching event timestamps to chart."}</small>`;
  };

  const refresh = async () => {
    // Avoid overlapping 15-second polling requests when the API is slow.
    if (refreshInProgress) return;
    refreshInProgress = true;
    try {
      const url = new URL(panel.dataset.apiUrl, window.location.href);
      if (activeFilter) url.searchParams.set("q", activeFilter);
      url.searchParams.set("range", rangeSelect.value);
      url.searchParams.set("platform", selectedPlatform);
      const response = await fetch(url, { credentials: "same-origin", cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(response.status === 401 ? "Sign in again to view your agent feed." : (data.error || "Agent feed is temporarily unavailable."));
      onlineValue.textContent = data.online;
      connectedValue.textContent = data.connected;
      alertValue.textContent = data.alerts_24h;
      renderLatestAlert(data.latest_alert);
      renderDeviceHealth(Array.isArray(data.devices) ? data.devices : []);
      renderCharts(Array.isArray(data.events) ? data.events : []);
      if (Array.isArray(data.stats)) renderStats(data.stats, data.stats_field);
      else renderEvents(Array.isArray(data.events) ? data.events : [], data.display_fields);
      status.textContent = data.connected === 0
        ? "No endpoint agent is connected. Choose a platform in Agents and install its device agent."
        : `${data.online} device(s) online; ${Array.isArray(data.stats) ? data.stats.length + " grouped result(s)" : data.events.length + " matching event(s)"} in ${rangeLabels[data.time_range] || "selected time range"}; refreshed just now.`;
      status.classList.toggle("agent-feed-online", data.online > 0);
      status.classList.toggle("agent-feed-warning", data.connected > data.online);
    } catch (error) {
      status.textContent = error.message || "Agent feed is temporarily unavailable.";
      status.classList.remove("agent-feed-online");
      status.classList.add("agent-feed-warning");
      statsWrap.hidden = true;
      eventsWrap.hidden = false;
      showMessage(error.message || "Agent feed is temporarily unavailable.");
    } finally {
      refreshInProgress = false;
    }
  };

  filterForm.addEventListener("submit", (event) => {
    event.preventDefault();
    activeFilter = filterInput.value.trim();
    refresh();
  });
  rangeSelect.addEventListener("change", refresh);
  clearFilter.addEventListener("click", () => {
    filterInput.value = "";
    activeFilter = "";
    rangeSelect.value = "24h";
    refresh();
  });

  platformTabs.addEventListener("click", (event) => {
    const button = event.target.closest("[data-agent-platform]");
    if (!button) return;
    selectedPlatform = button.dataset.agentPlatform;
    platformTabs.querySelectorAll("[data-agent-platform]").forEach((tab) => {
      const active = tab === button;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-pressed", String(active));
    });
    const names = { all: "all connected platforms", windows: "Windows agent logs", linux: "Linux agent logs", macos: "macOS agent logs" };
    platformCaption.textContent = `Showing ${names[selectedPlatform]}. Charts, filters, and the event table use this selection.`;
    refresh();
  });

  refresh();
  window.setInterval(refresh, 15000);
});
