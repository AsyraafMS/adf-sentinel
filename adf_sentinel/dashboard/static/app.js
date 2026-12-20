/* ADF Sentinel Trends Dashboard — vanilla JS, strict CSP, textContent-only DOM. */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var SEV_STACK = ["info", "low", "medium", "high", "critical"];
  var SEV_DISPLAY = ["critical", "high", "medium", "low", "info"];
  var SEV_COLORS = {
    critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8", info: "#64748b"
  };

  var state = {
    range: "all", category: "", severity: "", inFlight: false,
    lastTs: null, lastCampaigns: null, lastSummary: null
  };

  function byId(id) { return document.getElementById(id); }
  function clearEl(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function mk(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function addEmptyRow(tbody, cols, msg) {
    var tr = mk("tr");
    var td = mk("td", "empty", msg);
    td.colSpan = cols;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i++) node.setAttribute(keys[i], String(attrs[keys[i]]));
    }
    return node;
  }

  function safeSev(raw) {
    var s = String(raw || "info").toLowerCase();
    return Object.prototype.hasOwnProperty.call(SEV_COLORS, s) ? s : "info";
  }

  function sevBadge(raw) { return mk("span", "sev sev-" + safeSev(raw), raw || "info"); }
  function fmtUtc(isoStr) { return isoStr ? String(isoStr).replace("T", " ").replace(/\.000Z$/, "Z") : "—"; }
  function fmtNum(n) { return (typeof n === "number" && isFinite(n)) ? n.toLocaleString("en-US") : "—"; }
  function fmtFixed(n, d) { return (typeof n === "number" && isFinite(n)) ? n.toFixed(d) : "—"; }

  function fmtBucketAxis(isoStr, bucket) {
    var s = String(isoStr || "");
    if (bucket === "day") return s.slice(5, 10) || s;
    return s.length >= 16 ? s.slice(5, 10) + " " + s.slice(11, 16) : s;
  }

  function rangeParams() {
    var nowMs = Date.now();
    if (state.range === "24h") {
      return { since: new Date(nowMs - 86400000).toISOString(), bucket: "hour" };
    }
    if (state.range === "7d") {
      return { since: new Date(nowMs - 7 * 86400000).toISOString(), bucket: "day" };
    }
    return { since: "", bucket: "day" };
  }

  function buildUrl(path, params) {
    var qs = new URLSearchParams();
    var keys = Object.keys(params);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var v = params[k];
      if (v !== undefined && v !== null && v !== "") {
        qs.set(k, String(v));
      }
    }
    var q = qs.toString();
    return q ? path + "?" + q : path;
  }

  function fetchJson(url) {
    return fetch(url, { cache: "no-store", headers: { Accept: "application/json" } })
      .then(function (resp) {
        return resp.json().catch(function () { return {}; }).then(function (data) {
          if (!resp.ok) {
            throw new Error(data.error || ("HTTP " + resp.status));
          }
          return data;
        });
      });
  }

  function showError(msg) {
    var el = byId("error-banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = "Failed to load dashboard data: " + msg;
    el.classList.remove("hidden");
  }

  function renderLegend() {
    var el = byId("ts-legend");
    clearEl(el);
    for (var i = 0; i < SEV_DISPLAY.length; i++) {
      var sev = SEV_DISPLAY[i];
      var item = mk("span", "legend-item");
      var sw = mk("span", "swatch");
      sw.style.backgroundColor = SEV_COLORS[sev];
      item.appendChild(sw);
      item.appendChild(document.createTextNode(sev));
      el.appendChild(item);
    }
  }

  function renderSummary(data) {
    state.lastSummary = data;
    var totals = (data && data.totals) || {};
    var bySev = totals.by_severity || {};
    var byCat = totals.by_category || {};
    var status = (data && data.status) || {};
    var files = (data && data.files) || [];

    var totalAlerts = totals.alerts || 0;
    var crit = bySev.critical || 0;
    var high = bySev.high || 0;
    var critHigh = crit + high;

    byId("card-total").textContent = fmtNum(totalAlerts);
    byId("card-total-sub").textContent = "Range: " + state.range;

    var chEl = byId("card-crithigh");
    chEl.textContent = fmtNum(critHigh);
    if (crit > 0) chEl.classList.add("val-danger");
    else chEl.classList.remove("val-danger");
    byId("card-crithigh-sub").textContent = crit + " critical · " + high + " high";

    byId("card-suppressed").textContent = fmtNum(totals.suppressed || 0);
    var reasons = totals.suppressed_reasons || {};
    var rKeys = Object.keys(reasons).sort(function (a, b) {
      return (reasons[b] || 0) - (reasons[a] || 0);
    });
    byId("card-suppressed-sub").textContent = rKeys.length
      ? "Top: " + rKeys[0] + " (" + reasons[rKeys[0]] + ")"
      : "No suppressed findings";

    byId("card-sources").textContent = fmtNum(totals.active_sources || 0);
    byId("card-last").textContent = totals.last_alert_utc ? fmtUtc(totals.last_alert_utc) : "—";
    byId("card-last-sub").textContent = totals.last_alert_utc ? "Most recent in range" : "No alerts yet";

    var ksBadge = byId("kill-switch-badge");
    if (status.kill_switch === true) ksBadge.classList.remove("hidden");
    else ksBadge.classList.add("hidden");

    renderCategoryBars(byCat);

    var badTotal = 0;
    var fileParts = [];
    for (var i = 0; i < files.length; i++) {
      badTotal += files[i].bad_lines || 0;
      var base = String(files[i].path || "").split("/").pop() || files[i].path;
      fileParts.push(base + " (" + (files[i].alerts || 0) + ")");
    }
    var filesText = files.length
      ? "Files: " + fileParts.join(", ") + (badTotal ? " · " + badTotal + " bad lines skipped" : "")
      : "Files: none configured";
    byId("files-footer").textContent = filesText;

    if (Object.keys(status).length > 0) {
      var parts = [];
      if (typeof status.events === "number") parts.push("events=" + fmtNum(status.events));
      if (typeof status.findings === "number") parts.push("findings=" + fmtNum(status.findings));
      if (typeof status.malformed === "number") parts.push("malformed=" + fmtNum(status.malformed));
      if (status.updated_utc) parts.push("updated=" + fmtUtc(status.updated_utc));
      byId("engine-footer").textContent = "Status: " + (parts.length ? parts.join(" · ") : "available");
    } else {
      byId("engine-footer").textContent = "Status: status.json not present";
    }
  }

  function renderCategoryBars(byCat) {
    var wrap = byId("cat-bars");
    clearEl(wrap);
    var entries = Object.keys(byCat).map(function (k) {
      return { name: k, count: byCat[k] || 0 };
    });
    entries.sort(function (a, b) {
      return b.count - a.count || a.name.localeCompare(b.name);
    });
    if (!entries.length) {
      wrap.appendChild(mk("div", "empty", "No alerts yet."));
      return;
    }
    var maxVal = entries[0].count || 1;
    for (var i = 0; i < entries.length; i++) {
      (function (entry) {
        var btn = mk("button", "bar-row" + (state.category === entry.name ? " selected" : ""));
        btn.type = "button";
        btn.appendChild(mk("span", "bar-name", entry.name));
        var track = mk("span", "bar-track");
        var fill = mk("span", "bar-fill");
        fill.style.width = Math.max(3, Math.round((entry.count / maxVal) * 100)) + "%";
        track.appendChild(fill);
        btn.appendChild(track);
        btn.appendChild(mk("span", "bar-count", fmtNum(entry.count)));
        btn.addEventListener("click", function () {
          state.category = state.category === entry.name ? "" : entry.name;
          updateFilterChips();
          if (state.lastSummary) renderCategoryBars((state.lastSummary.totals || {}).by_category || {});
          refreshAlertsOnly();
        });
        wrap.appendChild(btn);
      })(entries[i]);
    }
  }

  function positionTooltip(wrap, tt, xPx, yPx) {
    var w = wrap.clientWidth || 400;
    var tw = tt.offsetWidth || 180;
    var left = xPx + 12;
    if (left + tw > w - 6) left = Math.max(6, xPx - tw - 12);
    tt.style.left = left + "px";
    tt.style.top = Math.max(6, yPx - 12) + "px";
  }

  function addTtRow(tt, label, value) {
    var row = mk("div", "tt-row");
    row.appendChild(mk("span", "", label));
    row.appendChild(mk("strong", "", value));
    tt.appendChild(row);
  }

  function drawGridLine(svg, pad, plotW, y, label, isZero) {
    svg.appendChild(svgEl("line", {
      x1: pad.left, y1: y, x2: pad.left + plotW, y2: y,
      stroke: isZero ? "#334155" : "#1e293b", "stroke-width": 1
    }));
    var lbl = svgEl("text", {
      x: pad.left - 8, y: y + 4, "text-anchor": "end", fill: "#64748b",
      "font-size": 11, "font-family": "ui-monospace, SFMono-Regular, Menlo, monospace"
    });
    lbl.textContent = label;
    svg.appendChild(lbl);
  }

  function renderTimeseries(data) {
    state.lastTs = data;
    var wrap = byId("ts-chart");
    clearEl(wrap);
    var points = (data && data.points) || [];
    var bucket = (data && data.bucket) || "hour";
    byId("ts-meta").textContent = points.length
      ? points.length + " " + bucket + (points.length === 1 ? " bucket" : " buckets")
      : "No alerts in range";

    if (!points.length) {
      wrap.appendChild(mk("div", "empty", "No alerts yet."));
      return;
    }

    var width = Math.max(320, wrap.clientWidth || 720);
    var height = 240;
    var pad = { top: 14, right: 16, bottom: 34, left: 42 };
    var plotW = width - pad.left - pad.right;
    var plotH = height - pad.top - pad.bottom;

    var maxTotal = 1;
    for (var i = 0; i < points.length; i++) {
      if ((points[i].total || 0) > maxTotal) maxTotal = points[i].total;
    }
    var yMax = maxTotal <= 4 ? Math.max(4, maxTotal) : Math.ceil(maxTotal / 4) * 4;

    var svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height, width: width, height: height,
      role: "img", "aria-label": "Alerts over time stacked by severity"
    });

    for (var g = 0; g <= 4; g++) {
      var val = Math.round((yMax / 4) * g);
      var y = pad.top + plotH - (val / yMax) * plotH;
      drawGridLine(svg, pad, plotW, y, String(val), g === 0);
    }

    var tooltip = mk("div", "chart-tooltip hidden");
    var slotW = plotW / points.length;
    var barW = Math.max(2, Math.min(36, slotW * 0.72));
    var maxTicks = Math.max(2, Math.floor(plotW / 92));
    var tickStride = Math.max(1, Math.ceil(points.length / maxTicks));

    for (var idx = 0; idx < points.length; idx++) {
      (function (pt, iIdx) {
        var cx = pad.left + slotW * iIdx + slotW / 2;
        var x = cx - barW / 2;
        var sevMap = pt.by_severity || {};
        var yCursor = pad.top + plotH;

        for (var s = 0; s < SEV_STACK.length; s++) {
          var sevName = SEV_STACK[s];
          var cnt = sevMap[sevName] || 0;
          if (cnt <= 0) continue;
          var h = Math.max(1, (cnt / yMax) * plotH);
          yCursor -= h;
          svg.appendChild(svgEl("rect", {
            x: x.toFixed(1), y: yCursor.toFixed(1),
            width: barW.toFixed(1), height: h.toFixed(1),
            fill: SEV_COLORS[sevName], rx: 1
          }));
        }

        if (iIdx % tickStride === 0 || iIdx === points.length - 1) {
          var xLbl = svgEl("text", {
            x: cx.toFixed(1), y: height - 10, "text-anchor": "middle", fill: "#64748b",
            "font-size": 10, "font-family": "ui-monospace, SFMono-Regular, Menlo, monospace"
          });
          xLbl.textContent = fmtBucketAxis(pt.t, bucket);
          svg.appendChild(xLbl);
        }

        var hit = svgEl("rect", {
          x: (pad.left + slotW * iIdx).toFixed(1), y: pad.top,
          width: Math.max(4, slotW).toFixed(1), height: plotH, fill: "transparent"
        });
        hit.addEventListener("mouseenter", function () {
          hit.setAttribute("fill", "rgba(56, 189, 248, 0.09)");
          clearEl(tooltip);
          tooltip.appendChild(mk("div", "tt-head", fmtUtc(pt.t)));
          addTtRow(tooltip, "Total", fmtNum(pt.total || 0));
          for (var j = 0; j < SEV_DISPLAY.length; j++) {
            var sn = SEV_DISPLAY[j];
            if ((sevMap[sn] || 0) > 0) addTtRow(tooltip, sn, fmtNum(sevMap[sn]));
          }
          var cats = pt.by_category || {};
          var cKeys = Object.keys(cats).sort(function (a, b) { return cats[b] - cats[a]; }).slice(0, 3);
          for (var c = 0; c < cKeys.length; c++) {
            addTtRow(tooltip, cKeys[c], fmtNum(cats[cKeys[c]]));
          }
          tooltip.classList.remove("hidden");
          positionTooltip(wrap, tooltip, cx, pad.top + 18);
        });
        hit.addEventListener("mouseleave", function () {
          hit.setAttribute("fill", "transparent");
          tooltip.classList.add("hidden");
        });
        svg.appendChild(hit);
      })(points[idx], idx);
    }

    wrap.appendChild(svg);
    wrap.appendChild(tooltip);
  }

  function renderCampaigns(rows) {
    state.lastCampaigns = rows;
    var list = Array.isArray(rows) ? rows : [];
    byId("campaign-meta").textContent = list.length
      ? list.length + " campaign " + (list.length === 1 ? "alert" : "alerts") + " · dashed line = 0.65 gate"
      : "No campaign alerts in range";

    renderCampaignChart(list);

    var tbody = byId("campaign-tbody");
    clearEl(tbody);
    if (!list.length) {
      addEmptyRow(tbody, 10, "No campaign alerts yet.");
      return;
    }

    for (var i = list.length - 1; i >= 0; i--) {
      var row = list[i];
      var tr = mk("tr");
      tr.appendChild(mk("td", "mono", fmtUtc(row.created_utc)));
      var sevTd = mk("td");
      sevTd.appendChild(sevBadge(row.severity));
      tr.appendChild(sevTd);
      tr.appendChild(mk("td", "mono", fmtFixed(row.confidence, 2)));
      tr.appendChild(mk("td", "mono", row.variant || "—"));
      var epStr = row.episodes !== null && row.episodes !== undefined
        ? String(row.episodes) + (row.attack_episodes !== null && row.attack_episodes !== undefined ? " (" + row.attack_episodes + " atk)" : "")
        : "—";
      tr.appendChild(mk("td", "mono", epStr));
      tr.appendChild(mk("td", "cell-wrap", Array.isArray(row.tools) && row.tools.length ? row.tools.join(", ") : "—"));
      tr.appendChild(mk("td", "cell-wrap", Array.isArray(row.stages) && row.stages.length ? row.stages.join(", ") : "—"));
      tr.appendChild(mk("td", "mono", fmtFixed(row.adaptation, 2)));
      tr.appendChild(mk("td", "mono", row.source || "—"));
      tr.appendChild(mk("td", "mono", row.asset || "—"));
      tbody.appendChild(tr);
    }
  }

  function renderCampaignChart(list) {
    var wrap = byId("campaign-chart");
    clearEl(wrap);
    var scored = [];
    for (var i = 0; i < list.length; i++) {
      if (typeof list[i].confidence === "number" && isFinite(list[i].confidence)) {
        var tMs = Date.parse(list[i].created_utc);
        scored.push({ row: list[i], t: isFinite(tMs) ? tMs : i });
      }
    }
    if (!scored.length) {
      wrap.appendChild(mk("div", "empty", "No campaign confidence history yet."));
      return;
    }

    var width = Math.max(320, wrap.clientWidth || 720);
    var height = 190;
    var pad = { top: 14, right: 22, bottom: 30, left: 44 };
    var plotW = width - pad.left - pad.right;
    var plotH = height - pad.top - pad.bottom;

    var svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      width: width,
      height: height,
      role: "img",
      "aria-label": "Campaign confidence trend over time"
    });

    var yTicks = [0, 0.25, 0.5, 0.75, 1.0];
    for (var g = 0; g < yTicks.length; g++) {
      var tv = yTicks[g];
      drawGridLine(svg, pad, plotW, pad.top + plotH - tv * plotH, tv.toFixed(2), tv === 0);
    }

    var gateY = pad.top + plotH - 0.65 * plotH;
    svg.appendChild(svgEl("line", {
      x1: pad.left, y1: gateY, x2: pad.left + plotW, y2: gateY,
      stroke: "#38bdf8", "stroke-opacity": 0.45, "stroke-dasharray": "4 4", "stroke-width": 1
    }));

    var minT = scored[0].t;
    var maxT = scored[scored.length - 1].t;
    var span = maxT - minT;
    var coords = [];
    for (var k = 0; k < scored.length; k++) {
      var frac = scored.length === 1 ? 0.5 : (span > 0 ? (scored[k].t - minT) / span : k / (scored.length - 1));
      var px = pad.left + frac * plotW;
      var cVal = Math.max(0, Math.min(1, scored[k].row.confidence));
      var py = pad.top + plotH - cVal * plotH;
      coords.push({ x: px, y: py, row: scored[k].row });
    }

    if (coords.length > 1) {
      var polyPts = coords.map(function (c) { return c.x.toFixed(1) + "," + c.y.toFixed(1); }).join(" ");
      svg.appendChild(svgEl("polyline", {
        points: polyPts, fill: "none", stroke: "#38bdf8", "stroke-width": 2, "stroke-opacity": 0.85
      }));
    }

    var tooltip = mk("div", "chart-tooltip hidden");
    var labelIndices = coords.length <= 2 ? [0, coords.length - 1] : [0, Math.floor(coords.length / 2), coords.length - 1];
    var shownIdx = {};
    for (var li = 0; li < labelIndices.length; li++) {
      var idx = labelIndices[li];
      if (shownIdx[idx] || !coords[idx]) continue;
      shownIdx[idx] = true;
      var xLbl = svgEl("text", {
        x: coords[idx].x.toFixed(1),
        y: height - 8,
        "text-anchor": "middle",
        fill: "#64748b",
        "font-size": 10,
        "font-family": "ui-monospace, SFMono-Regular, Menlo, monospace"
      });
      xLbl.textContent = fmtBucketAxis(coords[idx].row.created_utc, "hour");
      svg.appendChild(xLbl);
    }

    for (var p = 0; p < coords.length; p++) {
      (function (pt) {
        var col = SEV_COLORS[safeSev(pt.row.severity)];
        var dot = svgEl("circle", {
          cx: pt.x.toFixed(1), cy: pt.y.toFixed(1), r: 5,
          fill: col, stroke: "#0b101b", "stroke-width": 2
        });
        var hit = svgEl("circle", {
          cx: pt.x.toFixed(1), cy: pt.y.toFixed(1), r: 12,
          fill: "transparent"
        });
        hit.addEventListener("mouseenter", function () {
          dot.setAttribute("r", "7");
          clearEl(tooltip);
          tooltip.appendChild(mk("div", "tt-head", fmtUtc(pt.row.created_utc)));
          var kv = [
            ["Confidence", fmtFixed(pt.row.confidence, 2)],
            ["Severity", pt.row.severity || "—"],
            ["Variant", pt.row.variant || "—"],
            ["Episodes", pt.row.episodes !== null ? String(pt.row.episodes) : "—"],
            ["Adaptation", fmtFixed(pt.row.adaptation, 2)],
            ["Source", pt.row.source || "—"]
          ];
          for (var j = 0; j < kv.length; j++) {
            addTtRow(tooltip, kv[j][0], kv[j][1]);
          }
          tooltip.classList.remove("hidden");
          positionTooltip(wrap, tooltip, pt.x, pt.y);
        });
        hit.addEventListener("mouseleave", function () {
          dot.setAttribute("r", "5");
          tooltip.classList.add("hidden");
        });
        svg.appendChild(dot);
        svg.appendChild(hit);
      })(coords[p]);
    }

    wrap.appendChild(svg);
    wrap.appendChild(tooltip);
  }

  function renderTopTable(tbodyId, rows, emptyMsg) {
    var tbody = byId(tbodyId);
    clearEl(tbody);
    var list = Array.isArray(rows) ? rows : [];
    if (!list.length) {
      addEmptyRow(tbody, 3, emptyMsg);
      return;
    }
    var maxCount = list[0].count || 1;
    for (var i = 0; i < list.length; i++) {
      var trRow = mk("tr");
      trRow.appendChild(mk("td", "mono", list[i].name));
      var barTd = mk("td", "mini-bar-cell");
      var track = mk("div", "bar-track");
      var fill = mk("div", "bar-fill");
      fill.style.width = Math.max(4, Math.round(((list[i].count || 0) / maxCount) * 100)) + "%";
      track.appendChild(fill);
      barTd.appendChild(track);
      trRow.appendChild(barTd);
      trRow.appendChild(mk("td", "num", fmtNum(list[i].count || 0)));
      tbody.appendChild(trRow);
    }
  }

  function renderAlerts(rows) {
    var tbody = byId("alerts-tbody");
    clearEl(tbody);
    var list = Array.isArray(rows) ? rows : [];
    var parts = ["Showing " + list.length];
    if (state.category) parts.push("category=" + state.category);
    if (state.severity) parts.push("severity=" + state.severity);
    byId("alerts-meta").textContent = parts.join(" · ");

    if (!list.length) {
      var msg = (state.category || state.severity) ? "No alerts match the current filter." : "No alerts yet.";
      addEmptyRow(tbody, 6, msg);
      return;
    }

    for (var i = 0; i < list.length; i++) {
      var a = list[i];
      var trRow = mk("tr");
      trRow.appendChild(mk("td", "mono", fmtUtc(a.created_utc)));
      var sevTd = mk("td");
      sevTd.appendChild(sevBadge(a.severity));
      trRow.appendChild(sevTd);
      trRow.appendChild(mk("td", "mono", a.category || "—"));
      trRow.appendChild(mk("td", "cell-title", a.title || "—"));
      trRow.appendChild(mk("td", "mono", a.source || "—"));
      trRow.appendChild(mk("td", "mono", a.asset || "—"));
      tbody.appendChild(trRow);
    }
  }

  function updateFilterChips() {
    var chip = byId("cat-chip");
    if (state.category) {
      byId("cat-chip-label").textContent = "category: " + state.category;
      chip.classList.remove("hidden");
    } else {
      chip.classList.add("hidden");
      byId("cat-chip-label").textContent = "";
    }
  }

  function refreshAlertsOnly() {
    var rp = rangeParams();
    var url = buildUrl("/api/alerts", {
      limit: 50, since: rp.since, category: state.category, severity: state.severity
    });
    fetchJson(url).then(renderAlerts).catch(function (err) { showError(err.message); });
  }

  function refreshAll() {
    if (state.inFlight) return;
    state.inFlight = true;
    var btn = byId("refresh-btn");
    btn.disabled = true;
    var rp = rangeParams();

    Promise.all([
      fetchJson(buildUrl("/api/summary", { since: rp.since })),
      fetchJson(buildUrl("/api/timeseries", { bucket: rp.bucket, since: rp.since })),
      fetchJson(buildUrl("/api/top", { dim: "source", limit: 10, since: rp.since })),
      fetchJson(buildUrl("/api/top", { dim: "asset", limit: 10, since: rp.since })),
      fetchJson(buildUrl("/api/campaigns", { since: rp.since })),
      fetchJson(buildUrl("/api/alerts", {
        limit: 50, since: rp.since, category: state.category, severity: state.severity
      }))
    ]).then(function (res) {
      showError("");
      renderSummary(res[0]);
      renderTimeseries(res[1]);
      renderTopTable("top-sources-tbody", res[2], "No sources yet.");
      renderTopTable("top-assets-tbody", res[3], "No assets yet.");
      renderCampaigns(res[4]);
      renderAlerts(res[5]);
      byId("last-refreshed").textContent = "Refreshed " + fmtUtc(new Date().toISOString().slice(0, 19) + "Z");
    }).catch(function (err) {
      showError(err && err.message ? err.message : "request error");
    }).finally(function () {
      state.inFlight = false;
      btn.disabled = false;
    });
  }

  function init() {
    renderLegend();

    var rangeBtns = document.querySelectorAll("[data-range]");
    for (var i = 0; i < rangeBtns.length; i++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var next = btn.getAttribute("data-range");
          if (!next || next === state.range) return;
          state.range = next;
          for (var j = 0; j < rangeBtns.length; j++) {
            rangeBtns[j].classList.toggle("active", rangeBtns[j] === btn);
          }
          refreshAll();
        });
      })(rangeBtns[i]);
    }

    byId("refresh-btn").addEventListener("click", refreshAll);

    byId("cat-chip-clear").addEventListener("click", function () {
      state.category = "";
      updateFilterChips();
      if (state.lastSummary) renderCategoryBars((state.lastSummary.totals || {}).by_category || {});
      refreshAlertsOnly();
    });

    byId("sev-filter").addEventListener("change", function (ev) {
      state.severity = ev.target.value || "";
      refreshAlertsOnly();
    });

    var resizeTimer = null;
    window.addEventListener("resize", function () {
      if (resizeTimer) window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(function () {
        if (state.lastTs) renderTimeseries(state.lastTs);
        if (state.lastCampaigns) renderCampaignChart(state.lastCampaigns);
      }, 150);
    });

    refreshAll();
    window.setInterval(refreshAll, 30000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
