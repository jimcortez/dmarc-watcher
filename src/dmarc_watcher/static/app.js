"use strict";

// ---- Actions ----
async function post(url) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "X-Requested-With": "dmarc-watcher" },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Request failed (${response.status})`);
  return body;
}

const status = document.getElementById("action-status");

document.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-post]");
  if (!button) return;
  const label = button.textContent;
  button.disabled = true;
  button.textContent = button.dataset.busy;
  try {
    await post(button.dataset.post);
    location.reload();
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
    button.textContent = label;
  }
});

for (const select of document.querySelectorAll(".filters select")) {
  select.addEventListener("change", () => select.form.requestSubmit());
}

// ---- Charts ----
const dataElement = document.getElementById("daily-data");
if (dataElement && window.Chart) {
  const days = JSON.parse(dataElement.textContent);
  const charts = [];
  const color = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  const draw = (id, series) => {
    const text = color("--text-2");
    const chart = new Chart(document.getElementById(id), {
      type: "bar",
      data: {
        labels: days.map((d) => d.day),
        datasets: series.map(([label, key, variable]) => ({
          label,
          data: days.map((d) => d[key]),
          backgroundColor: color(variable),
          // The surface-coloured top edge leaves a gap between stacked segments.
          borderColor: color("--surface"),
          borderWidth: { top: 2 },
          borderSkipped: false,
          borderRadius: { topLeft: 4, topRight: 4 },
          maxBarThickness: 24,
          stack: "all",
        })),
      },
      options: {
        animation: false,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        scales: {
          x: {
            stacked: true,
            grid: { display: false },
            border: { color: color("--axis") },
            ticks: {
              color: text,
              maxRotation: 0,
              autoSkipPadding: 16,
              callback: (_, index) => days[index].day.slice(5),
            },
          },
          y: {
            stacked: true,
            beginAtZero: true,
            suggestedMax: 4,
            grid: { color: color("--grid") },
            border: { display: false },
            ticks: { color: text, precision: 0, maxTicksLimit: 6 },
          },
        },
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: text, boxWidth: 12, boxHeight: 12 },
          },
          tooltip: { itemSort: (a, b) => b.datasetIndex - a.datasetIndex },
        },
      },
    });
    charts.push(chart);
  };

  const drawAll = () => {
    charts.splice(0).forEach((chart) => chart.destroy());
    draw("result-chart", [
      ["Passed DMARC", "passed", "--series-1"],
      ["Failed DMARC", "failed", "--series-2"],
    ]);
    draw("disposition-chart", [
      ["No action", "accepted", "--series-1"],
      ["Quarantined", "quarantined", "--series-2"],
      ["Rejected", "rejected", "--series-3"],
    ]);
  };
  drawAll();
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", drawAll);
}
