/* RootHound IDS 2.0 — Cyber-Emerald Matrix Vault & SOC Canvas Charts */
(function () {
  "use strict";

  function readPayload() {
    var el = document.getElementById("chart-data");
    if (!el) return null;
    try {
      return JSON.parse(el.textContent || "{}");
    } catch (err) {
      return null;
    }
  }

  function hydrateProgressBars() {
    var bars = document.querySelectorAll(".progress-fill[data-pct]");
    bars.forEach(function (bar) {
      var raw = parseFloat(bar.getAttribute("data-pct") || "0");
      var clamped = Math.max(0, Math.min(100, isNaN(raw) ? 0 : raw));
      bar.style.width = clamped + "%";
    });
  }

  function setupCanvas(canvas) {
    var rect = canvas.parentElement.getBoundingClientRect();
    var width = Math.max(240, Math.floor(rect.width));
    var height = Math.max(180, Math.floor(rect.height));
    var dpr = window.devicePixelRatio || 1;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    var ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return { ctx: ctx, width: width, height: height };
  }

  function drawEmptyState(ctx, w, h, message) {
    ctx.fillStyle = "#6b7280";
    ctx.font = "500 13px Inter, Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(message, w / 2, h / 2);
  }

  /* Subtle drifting matrix hex/telemetry stream behind the Hero Vault */
  function initMatrixBackdrop() {
    var canvas = document.getElementById("vaultMatrixBg");
    if (!canvas) return;
    var rect = canvas.parentElement.getBoundingClientRect();
    var w = Math.max(320, Math.floor(rect.width));
    var h = Math.max(260, Math.floor(rect.height));
    canvas.width = w;
    canvas.height = h;
    var ctx = canvas.getContext("2d");

    var tokens = "014625A7F9C3E0";
    var cols = Math.floor(w / 24);
    var drops = [];
    for (var i = 0; i < cols; i++) {
      drops.push(Math.random() * (h / 16));
    }

    function tick() {
      ctx.fillStyle = "rgba(8, 10, 13, 0.22)";
      ctx.fillRect(0, 0, w, h);
      ctx.font = "11px Consolas, monospace";

      for (var c = 0; c < cols; c++) {
        var ch = tokens.charAt(Math.floor(Math.random() * tokens.length));
        var x = c * 24 + 8;
        var y = drops[c] * 16;
        // Center columns glow brighter emerald like the reference backdrop
        var dist = Math.abs(x - w / 2) / (w / 2);
        var alpha = dist < 0.35 ? 0.36 : 0.12;
        ctx.fillStyle = "rgba(34, 197, 94, " + alpha + ")";
        ctx.fillText(ch, x, y);

        if (y > h && Math.random() > 0.96) {
          drops[c] = 0;
        }
        drops[c] += 0.42;
      }
      window.requestAnimationFrame(tick);
    }

    tick();
  }

  /* Glowing Holographic Security Cabinet / Core Rack */
  function initVaultCore() {
    var canvas = document.getElementById("vaultCoreCanvas");
    if (!canvas) return;
    var dpr = window.devicePixelRatio || 1;
    var w = 260;
    var h = 270;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    var ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    var pulse = 0;
    var hovered = false;

    canvas.addEventListener("mouseenter", function () { hovered = true; });
    canvas.addEventListener("mouseleave", function () { hovered = false; });

    function draw() {
      ctx.clearRect(0, 0, w, h);
      pulse += 0.03;
      var glowAlpha = (hovered ? 0.42 : 0.24) + Math.sin(pulse) * 0.06;

      // Ambient emerald radial aura
      var aura = ctx.createRadialGradient(w / 2, h / 2, 18, w / 2, h / 2, 135);
      aura.addColorStop(0, "rgba(16, 185, 129, " + (glowAlpha + 0.16) + ")");
      aura.addColorStop(0.6, "rgba(16, 185, 129, 0.08)");
      aura.addColorStop(1, "rgba(16, 185, 129, 0)");
      ctx.fillStyle = aura;
      ctx.fillRect(0, 0, w, h);

      // Cabinet outer chassis (isometric-inspired front rack)
      var rx = 56;
      var ry = 22;
      var rw = 148;
      var rh = 222;

      ctx.fillStyle = "rgba(4, 34, 21, 0.72)";
      ctx.strokeStyle = hovered ? "#6ee7b7" : "#22c55e";
      ctx.lineWidth = hovered ? 2.2 : 1.6;
      ctx.beginPath();
      ctx.roundRect(rx, ry, rw, rh, 8);
      ctx.fill();
      ctx.stroke();

      // Inner vertical rail guides
      ctx.strokeStyle = "rgba(52, 211, 153, 0.35)";
      ctx.lineWidth = 1;
      ctx.strokeRect(rx + 10, ry + 10, rw - 20, rh - 20);

      // 4 Security Rack Drawers (matching the 4 callout modules)
      var scanRow = Math.floor((pulse * 0.9) % 4);
      for (var i = 0; i < 4; i++) {
        var dy = ry + 18 + i * 50;
        var dh = 40;
        var active = i === scanRow;

        ctx.fillStyle = active
          ? "rgba(16, 185, 129, 0.34)"
          : "rgba(6, 78, 59, 0.32)";
        ctx.strokeStyle = active
          ? "#6ee7b7"
          : "rgba(52, 211, 153, 0.45)";
        ctx.lineWidth = active ? 1.5 : 1;
        ctx.beginPath();
        ctx.roundRect(rx + 16, dy, rw - 32, dh, 4);
        ctx.fill();
        ctx.stroke();

        // Drawer handle slot + LED indicator
        ctx.fillStyle = active ? "#ecfdf5" : "#34d399";
        ctx.fillRect(rx + 56, dy + 17, 36, 4);

        ctx.beginPath();
        ctx.arc(rx + 28, dy + 19, 3, 0, Math.PI * 2);
        ctx.fillStyle = active ? "#a7f3d0" : "#10b981";
        ctx.fill();
      }

      // Connector stubs on left and right edges
      ctx.strokeStyle = "rgba(52, 211, 153, 0.55)";
      ctx.lineWidth = 1.2;
      [62, 162].forEach(function (cy) {
        ctx.beginPath();
        ctx.moveTo(8, cy);
        ctx.lineTo(rx, cy);
        ctx.moveTo(rx + rw, cy);
        ctx.lineTo(w - 8, cy);
        ctx.stroke();
      });

      window.requestAnimationFrame(draw);
    }

    draw();
  }

  function drawAreaTimeline(canvasId, buckets) {
    var canvas = document.getElementById(canvasId);
    if (!canvas) return;
    var box = setupCanvas(canvas);
    var ctx = box.ctx;
    var w = box.width;
    var h = box.height;
    ctx.clearRect(0, 0, w, h);

    if (!buckets || !buckets.length) {
      drawEmptyState(ctx, w, h, "No security events recorded yet");
      return;
    }

    var labels = buckets.map(function (b) { return (b.bucket || "").slice(5); });
    var values = buckets.map(function (b) { return b.count || 0; });
    var maxVal = Math.max.apply(null, values.concat([1]));

    var padL = 38;
    var padR = 16;
    var padT = 18;
    var padB = 30;
    var chartW = w - padL - padR;
    var chartH = h - padT - padB;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.07)";
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 4]);
    for (var g = 0; g <= 3; g++) {
      var gy = padT + (chartH / 3) * g;
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
      ctx.stroke();

      var tickVal = Math.round(maxVal - (maxVal / 3) * g);
      ctx.fillStyle = "#6b7280";
      ctx.font = "11px Inter, Segoe UI, sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(String(tickVal), padL - 8, gy + 4);
    }
    ctx.setLineDash([]);

    var points = values.map(function (val, i) {
      var x = labels.length === 1
        ? padL + chartW / 2
        : padL + (i / (labels.length - 1)) * chartW;
      var y = padT + chartH - (val / maxVal) * chartH;
      return { x: x, y: y, val: val, label: labels[i] };
    });

    var grad = ctx.createLinearGradient(0, padT, 0, padT + chartH);
    grad.addColorStop(0, "rgba(34, 197, 94, 0.36)");
    grad.addColorStop(1, "rgba(16, 185, 129, 0.01)");

    if (points.length > 1) {
      ctx.beginPath();
      ctx.moveTo(points[0].x, padT + chartH);
      points.forEach(function (pt) { ctx.lineTo(pt.x, pt.y); });
      ctx.lineTo(points[points.length - 1].x, padT + chartH);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(points[0].x, points[0].y);
      points.forEach(function (pt) { ctx.lineTo(pt.x, pt.y); });
      ctx.strokeStyle = "#34d399";
      ctx.lineWidth = 2.2;
      ctx.stroke();
    }

    var step = Math.max(1, Math.ceil(points.length / 6));
    points.forEach(function (pt, idx) {
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 4, 0, Math.PI * 2);
      ctx.fillStyle = "#080a0d";
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#34d399";
      ctx.stroke();

      ctx.fillStyle = "#f8fafc";
      ctx.font = "600 11px Inter, Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(String(pt.val), pt.x, Math.max(padT + 10, pt.y - 9));

      if (idx % step === 0 || idx === points.length - 1) {
        ctx.fillStyle = "#9ca3af";
        ctx.font = "11px Inter, Segoe UI, sans-serif";
        ctx.fillText(pt.label, pt.x, h - 8);
      }
    });
  }

  function drawSeverityDonut(canvasId, sevMap) {
    var canvas = document.getElementById(canvasId);
    if (!canvas) return;
    var box = setupCanvas(canvas);
    var ctx = box.ctx;
    var w = box.width;
    var h = box.height;
    ctx.clearRect(0, 0, w, h);

    var items = [
      { key: "Critical", color: "#ef4444", val: (sevMap && sevMap.Critical) || 0 },
      { key: "High", color: "#f97316", val: (sevMap && sevMap.High) || 0 },
      { key: "Medium", color: "#f59e0b", val: (sevMap && sevMap.Medium) || 0 },
      { key: "Low", color: "#22c55e", val: (sevMap && sevMap.Low) || 0 }
    ];
    var total = items.reduce(function (acc, it) { return acc + it.val; }, 0);

    var cx = w / 2;
    var cy = h / 2;
    var radius = Math.min(w, h) * 0.36;
    var inner = radius * 0.62;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.arc(cx, cy, inner, 0, Math.PI * 2, true);
      ctx.fillStyle = "rgba(255, 255, 255, 0.08)";
      ctx.fill();

      ctx.fillStyle = "#9ca3af";
      ctx.font = "700 20px Inter, Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("0", cx, cy + 4);
      ctx.fillStyle = "#6b7280";
      ctx.font = "11px Inter, Segoe UI, sans-serif";
      ctx.fillText("Alerts", cx, cy + 20);
      return;
    }

    var start = -Math.PI / 2;
    items.forEach(function (it) {
      if (it.val <= 0) return;
      var slice = (it.val / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, start, start + slice);
      ctx.arc(cx, cy, inner, start + slice, start, true);
      ctx.closePath();
      ctx.fillStyle = it.color;
      ctx.fill();
      start += slice;
    });

    ctx.fillStyle = "#f8fafc";
    ctx.font = "700 22px Inter, Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(String(total), cx, cy + 4);
    ctx.fillStyle = "#9ca3af";
    ctx.font = "11px Inter, Segoe UI, sans-serif";
    ctx.fillText("Total Alerts", cx, cy + 20);
  }

  function drawHorizontalBars(canvasId, catMap) {
    var canvas = document.getElementById(canvasId);
    if (!canvas) return;
    var box = setupCanvas(canvas);
    var ctx = box.ctx;
    var w = box.width;
    var h = box.height;
    ctx.clearRect(0, 0, w, h);

    var keys = catMap ? Object.keys(catMap) : [];
    if (!keys.length) {
      drawEmptyState(ctx, w, h, "No categories recorded yet");
      return;
    }

    var values = keys.map(function (k) { return catMap[k] || 0; });
    var maxVal = Math.max.apply(null, values.concat([1]));
    var palette = ["#34d399", "#22c55e", "#f97316", "#f59e0b"];

    var padX = 10;
    var startY = 20;
    var rowGap = Math.min(54, (h - 24) / keys.length);

    keys.forEach(function (label, idx) {
      var val = values[idx];
      var y = startY + idx * rowGap;
      var barW = w - padX * 2;

      ctx.fillStyle = "#e5e7eb";
      ctx.font = "500 12px Inter, Segoe UI, sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(label, padX, y);

      ctx.fillStyle = "#f8fafc";
      ctx.font = "700 12px Inter, Segoe UI, sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(String(val), w - padX, y);

      var trackY = y + 8;
      var trackH = 9;
      ctx.fillStyle = "rgba(255, 255, 255, 0.08)";
      ctx.fillRect(padX, trackY, barW, trackH);

      var fillW = Math.max(4, (val / maxVal) * barW);
      ctx.fillStyle = palette[idx % palette.length];
      ctx.fillRect(padX, trackY, fillW, trackH);
    });
  }

  function renderCharts() {
    var payload = readPayload();
    if (!payload) return;
    drawAreaTimeline("eventsChart", payload.events_over_time || []);
    drawSeverityDonut("severityChart", payload.severity_distribution || {});
    drawHorizontalBars("categoryChart", payload.category_distribution || {});
  }

  function init() {
    hydrateProgressBars();
    initMatrixBackdrop();
    initVaultCore();
    renderCharts();
  }

  window.addEventListener("DOMContentLoaded", init);
  window.addEventListener("resize", function () {
    initMatrixBackdrop();
    renderCharts();
  });
})();
