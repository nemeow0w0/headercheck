// headercheck web: only uses textContent (never innerHTML) so data from
// scanned sites can't inject HTML into this page.
const $ = (id) => document.getElementById(id);

function cell(row, text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  row.appendChild(td);
}

async function api(path, options) {
  const res = await fetch(path, options);
  const body = res.status === 204 ? null : await res.json();
  if (!res.ok) throw new Error(body && body.error ? body.error : `HTTP ${res.status}`);
  return body;
}

function showReport(scan) {
  $("report").hidden = false;
  $("grade").textContent = scan.grade || "?";
  $("grade").className = `grade grade-${scan.grade || "none"}`;
  $("report-url").textContent = scan.url;
  $("report-score").textContent = scan.error ? `failed: ${scan.error}` : `score ${scan.score} / 100`;
  const body = $("checks");
  body.replaceChildren();
  for (const c of (scan.result && scan.result.checks) || []) {
    const row = document.createElement("tr");
    cell(row, `${c.passed ? "✔" : "✘"} ${c.name}`, c.passed ? "pass" : "fail");
    cell(row, c.passed ? `${c.points}` : `0 / ${c.points}`);
    cell(row, c.detail);
    body.appendChild(row);
  }
}

async function loadRecent() {
  try {
    const { data } = await api("/api/scans?limit=10");
    const body = $("recent");
    body.replaceChildren();
    for (const s of data) {
      const row = document.createElement("tr");
      cell(row, s.id);
      cell(row, s.url);
      cell(row, s.status);
      cell(row, s.grade || "-");
      body.appendChild(row);
    }
  } catch (err) {
    $("message").textContent = `Could not load recent scans: ${err.message}`;
  }
}

async function waitForResult(id) {
  for (let i = 0; i < 30; i++) {
    const scan = await api(`/api/scans/${id}`);
    if (scan.status === "done" || scan.status === "failed") return scan;
    $("message").textContent = `Scan #${id}: ${scan.status}...`;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("no result after 30 seconds (is the worker running?)");
}

$("scan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("message").textContent = "Sending...";
  try {
    const { id } = await api("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("url").value }),
    });
    const scan = await waitForResult(id);
    $("message").textContent = "";
    showReport(scan);
  } catch (err) {
    $("message").textContent = `Error: ${err.message}`;
  }
  loadRecent();
});

loadRecent();
