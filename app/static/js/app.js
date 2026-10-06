// SentinelStack front-end. Loaded as an external file so the CSP can forbid inline scripts.
(function () {
  "use strict";

  function readJson(id) {
    var el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent); } catch (e) { return null; }
  }

  // Width bars: CSP blocks inline style attributes, so widths are applied via CSSOM.
  document.querySelectorAll("[data-width]").forEach(function (el) {
    requestAnimationFrame(function () { el.style.width = el.dataset.width + "%"; });
  });

  if (typeof Chart === "undefined") return;

  Chart.defaults.color = "#8796b3";
  Chart.defaults.font.family = '"Segoe UI", Inter, system-ui, sans-serif';
  Chart.defaults.borderColor = "rgba(31,43,69,.7)";
  Chart.defaults.plugins.legend.labels.boxWidth = 10;
  Chart.defaults.plugins.legend.labels.boxHeight = 10;

  var dept = readJson("deptData");
  if (dept) {
    new Chart(document.getElementById("deptChart"), {
      type: "bar",
      data: {
        labels: dept.labels,
        datasets: [{
          data: dept.values,
          backgroundColor: ["#5b8cff", "#7c5cff", "#22d3ee", "#22c55e", "#f59e0b", "#f43f5e", "#a78bfa"],
          borderRadius: 8,
          maxBarThickness: 46
        }]
      },
      options: {
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } }
      }
    });
  }

  var timeline = readJson("timelineData");
  if (timeline) {
    var ctx = document.getElementById("timelineChart").getContext("2d");
    var redFill = ctx.createLinearGradient(0, 0, 0, 280);
    redFill.addColorStop(0, "rgba(244,63,94,.35)");
    redFill.addColorStop(1, "rgba(244,63,94,0)");
    var blueFill = ctx.createLinearGradient(0, 0, 0, 280);
    blueFill.addColorStop(0, "rgba(91,140,255,.3)");
    blueFill.addColorStop(1, "rgba(91,140,255,0)");
    new Chart(ctx, {
      type: "line",
      data: {
        labels: timeline.labels,
        datasets: [
          { label: "Injection / XSS attempts", data: timeline.attacks, borderColor: "#f43f5e", backgroundColor: redFill, fill: true, tension: 0.35, pointRadius: 3 },
          { label: "Failed logins", data: timeline.logins, borderColor: "#5b8cff", backgroundColor: blueFill, fill: true, tension: 0.35, pointRadius: 3 }
        ]
      },
      options: {
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: { legend: { position: "top", align: "end" } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } }
      }
    });
  }

  var severity = readJson("severityData");
  if (severity) {
    var order = ["HIGH", "MEDIUM", "INFO"];
    var colors = { HIGH: "#f43f5e", MEDIUM: "#f59e0b", INFO: "#5b8cff" };
    var labels = order.filter(function (k) { return severity[k]; });
    new Chart(document.getElementById("severityChart"), {
      type: "doughnut",
      data: {
        labels: labels,
        datasets: [{ data: labels.map(function (k) { return severity[k]; }), backgroundColor: labels.map(function (k) { return colors[k]; }), borderColor: "#101829", borderWidth: 4 }]
      },
      options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend: { position: "bottom" } } }
    });
  }
})();
