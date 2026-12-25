"use strict";
/* The dashboard. It uses only the public API.
 *
 * Names, labels and file contents come from uploads and may hold HTML. They are
 * only ever added as text, through make() and textContent, never parsed.
 */

const API = "/api/v1";
const MAX_BYTES = 5 * 1024 * 1024; // the server's default limits; it checks again
const MAX_FILES = 50;
const PAGE = 50;
const HISTORY_PAGE = 20;
const LIST_STEP = 100;
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
// Every state has its own symbol and word, so color is never the only cue.
const ICONS = { Critical: "‼", High: "▲", Medium: "◆", Low: "•", None: "✓", Unknown: "?", Fail: "✕" };
const BAND_TEXT = {
  Critical: "Critical risk", High: "High risk", Medium: "Medium risk", Low: "Low risk",
  None: "No failures found", Unknown: "Unknown risk",
};

const $ = (id) => document.getElementById(id);
const state = { scan: null, request: 0, findingsRequest: 0, offset: 0, history: 0, files: [], charts: {}, trend: [] };

/* --- building the page --- */

function make(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name === "onclick") node.addEventListener("click", value);
    else if (value === true) node.setAttribute(name, "");
    else if (value !== false && value != null) node.setAttribute(name, value);
  }
  node.append(...children.map((c) => (c instanceof Node ? c : String(c)))); // strings become text
  return node;
}

const text = (value) => make("span", { class: "text" }, value);
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const date = (value) => new Date(value).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const announce = (message) => { $("live").textContent = message; };

function tag(level, words = level) {
  return make("span", { class: `tag is-${level.toLowerCase()}` },
    make("span", { class: "icon", "aria-hidden": "true" }, ICONS[level]), words);
}

function cell(label, ...children) {
  return make("td", { "data-label": label }, make("div", {}, ...children));
}

/* --- API --- */

class ApiError extends Error {
  constructor(message, details = [], status = 0) {
    super(message);
    this.details = details;
    this.status = status;
  }
}

function readError(status, body) {
  try {
    const error = JSON.parse(body).error;
    return new ApiError(error.message, error.details, status);
  } catch {
    return new ApiError(`The server gave an unexpected answer (${status}).`, [], status);
  }
}

const OFFLINE = "The server could not be reached. Check that it is running, then try again.";

async function api(path, options) {
  let response;
  try {
    response = await fetch(API + path, options);
  } catch {
    throw new ApiError(OFFLINE);
  }
  if (!response.ok) throw readError(response.status, await response.text());
  return response.status === 204 ? null : response.json();
}

function describeIssue(issue) {
  if (typeof issue !== "object" || issue === null) return String(issue);
  const where = [issue.file ?? issue.field, issue.line && `line ${issue.line}`].filter(Boolean).join(", ");
  return where ? `${where}: ${issue.message}` : issue.message;
}

function showError(box, error) {
  const message = error instanceof ApiError ? error.message : "Something went wrong in the dashboard. Reload the page.";
  if (!(error instanceof ApiError)) console.error(error);
  box.replaceChildren(make("strong", {}, "Error: "), message);
  if (error.details?.length) {
    box.append(make("ul", {}, ...error.details.map((d) => make("li", {}, describeIssue(d)))));
  }
  box.hidden = false;
}

const pageError = (error) => showError($("page-error"), error);

/* --- upload --- */

function addFiles(files) {
  $("upload-error").hidden = true;
  // A new file takes the place of one with the same name, such as a corrected copy.
  // Two new files with one name both stay: dropping one would leave it unscanned.
  const byName = (list) => Map.groupBy(list, (file) => file.name);
  state.files = [...new Map([...byName(state.files), ...byName([...files])]).values()].flat();
  showFiles();
}

function showFiles() {
  $("chosen").replaceChildren(...state.files.map((file, index) =>
    make("li", {},
      make("span", { class: "text" }, `${file.name} (${size(file.size)})`),
      make("button", {
        type: "button", "aria-label": `Remove ${file.name}`,
        onclick: () => {
          state.files.splice(index, 1);
          showFiles();
          ($("chosen").querySelectorAll("button")[Math.min(index, state.files.length - 1)] ?? $("files")).focus();
        },
      }, "Remove"))));
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function send(form, onProgress) {
  // XMLHttpRequest, because fetch does not report upload progress.
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", `${API}/scans`);
    request.upload.addEventListener("progress", (e) => onProgress(e.loaded, e.total));
    request.addEventListener("load", () => {
      if (request.status === 201) resolve(JSON.parse(request.responseText));
      else reject(readError(request.status, request.responseText));
    });
    request.addEventListener("error", () => reject(new ApiError(OFFLINE)));
    request.send(form);
  });
}

async function upload(event) {
  event.preventDefault();
  const box = $("upload-error");
  box.hidden = true;
  if (!state.files.length) return showError(box, new ApiError("Choose at least one file first."));
  // Checked here too: a server that stops reading early looks like a lost connection.
  if (state.files.length > MAX_FILES) return showError(box, new ApiError(`Uploads are limited to ${MAX_FILES} files.`));
  if (state.files.reduce((sum, f) => sum + f.size, 0) > MAX_BYTES) {
    return showError(box, new ApiError("Uploads are limited to 5 MB."));
  }

  const form = new FormData();
  for (const file of state.files) form.append("files", file, file.name);
  if ($("label").value.trim()) form.append("name", $("label").value.trim());
  const askAi = $("ai-review").checked;
  if (askAi) form.append("ai_review", "true");

  const controls = [$("start"), $("files"), $("label"), $("ai-review"), ...$("chosen").querySelectorAll("button")];
  const bar = $("bar");
  const started = Date.now();
  let timer;
  const scanning = () => {
    bar.removeAttribute("value"); // moving, without a percentage
    const tick = () => { $("progress-text").textContent = `${askAi ? "Scanning, then asking AI…" : "Scanning…"} ${Math.round((Date.now() - started) / 1000)} s`; };
    tick();
    timer ??= setInterval(tick, 1000);
    announce("Scanning");
  };
  controls.forEach((c) => { c.disabled = true; });
  bar.value = 0;
  $("progress-text").textContent = "Uploading…";
  $("progress").hidden = false;
  try {
    const scan = await send(form, (loaded, total) => {
      if (loaded < total) {
        bar.value = (100 * loaded) / total;
        $("progress-text").textContent = `Uploading… ${Math.round(bar.value)}%`;
      } else if (!timer) scanning();
    });
    state.files = [];
    $("upload").reset();
    showFiles();
    state.history = 0;
    await Promise.all([openScan(scan.id, { focus: true }), showPast()]);
    announce(`Scan finished. Score ${scan.score} of 100, ${BAND_TEXT[scan.band]}. ${scan.note ?? ""}`);
  } catch (error) {
    announce("");
    showError(box, error);
  } finally {
    clearInterval(timer);
    $("progress").hidden = true;
    controls.forEach((c) => { c.disabled = false; });
  }
}

function setUpDrop() {
  const zone = $("drop");
  // A file dropped beside the box would otherwise replace the page.
  for (const type of ["dragover", "drop"]) window.addEventListener(type, (e) => e.preventDefault());
  zone.addEventListener("dragover", () => zone.classList.add("over"));
  for (const type of ["dragleave", "drop"]) zone.addEventListener(type, () => zone.classList.remove("over"));
  zone.addEventListener("drop", (event) => {
    if ($("start").disabled) return;
    const entries = [...event.dataTransfer.items].map((item) => item.webkitGetAsEntry?.());
    const files = [...event.dataTransfer.files].filter((_, i) => !entries[i]?.isDirectory);
    addFiles(files);
    if (entries.some((entry) => entry?.isDirectory)) {
      showError($("upload-error"), new ApiError("Folders cannot be dropped here. Zip the folder and drop the zip."));
    }
  });
  $("files").addEventListener("change", (event) => {
    addFiles(event.target.files);
    event.target.value = ""; // the list below is what counts
  });
}

/* --- one scan --- */

async function openScan(id, { focus = false } = {}) {
  const request = ++state.request;
  const path = `/scans/${encodeURIComponent(id)}`;
  const [scan, review] = await Promise.all([api(path), api(`${path}/ai-review`)]);
  if (request !== state.request) return; // another scan was opened meanwhile
  state.scan = scan;
  if (location.hash !== `#scan=${scan.id}`) history.pushState(null, "", `#scan=${scan.id}`);
  $("page-error").hidden = true;
  $("empty").hidden = true;
  $("result").hidden = false;

  $("scan-name").replaceChildren(text(scan.name));
  $("scan-meta").textContent = [
    date(scan.created_at), plural(scan.file_count, "file"), plural(scan.resource_count, "resource"),
    plural(scan.passed_checks, "check") + " passed",
  ].join(" · ");
  showScore(scan);
  drawSeverity(scan);
  showIssues(scan);
  showReview(review);
  markCurrent();
  $("filters").reset();
  state.offset = 0;
  await showFindings();
  if (focus) $("scan-name").focus();
}

function showScore(scan) {
  const unknown = scan.band === "Unknown";
  const gauge = $("gauge");
  gauge.setAttribute("class", `is-${scan.band.toLowerCase()}`);
  gauge.setAttribute("aria-label", `Risk score ${scan.score} of 100, higher is worse. ${BAND_TEXT[scan.band]}.`);
  $("gauge-fill").setAttribute("stroke-dasharray", `${scan.score} 100`);
  $("gauge-score").textContent = scan.score;
  $("band").replaceChildren(tag(scan.band, BAND_TEXT[scan.band]));
  $("points").textContent = scan.total_points > scan.score
    ? `${plural(scan.total_points, "point")} before the cap of 100`
    : `${plural(scan.total_points, "point")}, no cap needed`;
  const note = $("note");
  note.replaceChildren(make("strong", {}, scan.note ?? ""));
  if (unknown) note.append(make("br"), "This is not a clean result: the real risk could be higher.");
  note.hidden = !scan.note;

  const row = (first, ...cells) =>
    make("tr", {}, make("th", { scope: "row" }, first), ...cells.map((c) => make("td", {}, c)));
  $("breakdown").replaceChildren(
    ...scan.breakdown.map((l) => row(tag(l.severity), l.findings.toLocaleString(), l.points_each, l.points.toLocaleString())),
    row(tag("Unknown", "Unknown checks"), scan.unknown_checks.toLocaleString(), 0, 0),
  );
  $("breakdown-total").replaceChildren(
    row("Total", "", "", scan.total_points.toLocaleString()), row("Score", "", "", scan.score));
  $("explain").textContent =
    "Each failed finding adds points for its severity. The score is the total, up to 100. " +
    "Unknown checks add nothing, so the real risk may be higher.";
}

function showIssues(scan) {
  const group = (title, help, lines) => {
    if (!lines.length) return [];
    const list = make("ul");
    const more = make("button", { type: "button", onclick: () => add() });
    let shown = 0;
    const add = () => {
      list.append(...lines.slice(shown, shown + LIST_STEP).map((l) => make("li", { class: "text" }, l)));
      shown = Math.min(shown + LIST_STEP, lines.length);
      more.textContent = `Show more (${(lines.length - shown).toLocaleString()} left)`;
      more.hidden = shown === lines.length;
    };
    add();
    return [make("div", {}, make("h3", {}, `${title} (${lines.length.toLocaleString()})`), make("p", { class: "hint" }, help), list, more)];
  };
  const groups = [
    ...group("Warnings", "Parts that were not checked and are not in the score.", scan.warnings.map(describeIssue)),
    ...group("File errors", "These could not be read, fully or in part.", scan.file_errors.map(describeIssue)),
    ...group("Skipped files", "In the zip, but not a type that is scanned.", scan.skipped_files),
  ];
  $("issue-groups").replaceChildren(...groups);
  $("issues").hidden = !groups.length;
}

const VERDICTS = { "likely risky": "Likely risky", "likely safe": "Likely safe", "cannot tell": "Cannot tell" };

/* AI text is untrusted too: like uploads, it is only ever added as text. */
function showReview(review) {
  $("ai").hidden = !review;
  if (!review) return;
  const done = review.status === "done";
  const left = [
    review.left_out.findings && plural(review.left_out.findings, "unknown finding"),
    review.left_out.resources && plural(review.left_out.resources, "resource"),
  ].filter(Boolean);
  $("ai-about").textContent = [
    done && `Answered by ${review.model}. AI answers can be wrong, and can differ between runs.`,
    left.length && `Left out because of the size limit: ${left.join(" and ")}.`,
    review.left_out.unsafe_resources &&
      `Left out because the name could not be safely sent: ${plural(review.left_out.unsafe_resources, "resource")}.`,
    done && !review.risks.length && "It suggested no other risks. That does not mean there are none.",
  ].filter(Boolean).join(" ");
  $("ai-unavailable").replaceChildren(make("strong", {}, "AI review unavailable. "), review.reason ?? "");
  $("ai-unavailable").hidden = done;
  $("ai-suggestions").replaceChildren(...review.suggestions.map((s) => make("tr", {},
    cell("Finding", make("strong", {}, s.rule_id), " ", s.title),
    cell("Resource", text(s.resource)),
    cell("AI view", VERDICTS[s.verdict]),
    cell("Reason", text(s.reason)),
    cell("Check", text(s.check)))));
  $("ai-findings").hidden = !review.suggestions.length;
  $("ai-risks").replaceChildren(...review.risks.map((r) => make("tr", {},
    cell("Risk", text(r.title)),
    cell("Resource", text(r.resource)),
    cell("Reason", text(r.reason)),
    cell("Check", text(r.check)))));
  $("ai-extra").hidden = !review.risks.length;
}

async function showFindings() {
  const request = ++state.findingsRequest;
  const query = new URLSearchParams({ limit: PAGE, offset: state.offset });
  for (const name of ["severity", "rule", "status"]) {
    if ($(`f-${name}`).value) query.set(name, $(`f-${name}`).value);
  }
  const filtered = [...query].length > 2;
  const page = await api(`/scans/${encodeURIComponent(state.scan.id)}/findings?${query}`);
  if (request !== state.findingsRequest) return;
  $("findings").replaceChildren(...page.items.map((f) => make("tr", {},
    cell("Severity", tag(f.severity)),
    cell("Status", f.status === "fail" ? tag("Fail", "Failed") : tag("Unknown")),
    cell("Rule", make("strong", {}, f.rule_id), " ", f.title),
    cell("File", text(f.file)),
    cell("Line", f.line ?? "Not known"),
    cell("Resource", text(f.resource)),
    cell("Evidence", f.message, " ", text(f.evidence)),
    cell("Fix", f.remediation))));
  $("findings-table").hidden = !page.total;
  const first = page.total ? page.offset + 1 : 0;
  if (page.total) {
    $("findings-count").textContent =
      `Showing ${first.toLocaleString()} to ${(page.offset + page.items.length).toLocaleString()} of ${plural(page.total, filtered ? "matching finding" : "finding")}`;
  } else if (filtered) {
    $("findings-count").textContent = "No findings match these filters.";
  } else {
    $("findings-count").textContent = state.scan.band === "Unknown"
      ? "No findings, but not everything could be checked. See “What was not checked”."
      : "No findings. Every check passed.";
  }
  showPages($("findings-pages"), page, (offset) => {
    state.offset = offset;
    return showFindings().then(() => $("findings-title").focus());
  });
}

function showPages(nav, page, go) {
  const pages = Math.ceil(page.total / page.limit);
  const current = Math.floor(page.offset / page.limit);
  nav.hidden = pages < 2;
  const button = (words, target) => make("button", {
    type: "button", disabled: target < 0 || target >= pages || target === current,
    onclick: () => go(target * page.limit).catch(pageError),
  }, words);
  nav.replaceChildren(
    button("First", 0), button("Previous", current - 1),
    make("span", {}, `Page ${(current + 1).toLocaleString()} of ${pages.toLocaleString()}`),
    button("Next", current + 1), button("Last", pages - 1));
}

/* --- history --- */

async function showPast() {
  const [list, stats] = await Promise.all([
    api(`/scans?limit=${HISTORY_PAGE}&offset=${state.history}`), api("/stats"),
  ]);
  if (!list.items.length && list.total) { // the last scan on this page was deleted
    state.history = Math.max(0, state.history - HISTORY_PAGE);
    return showPast();
  }
  $("past").hidden = !list.total;
  $("history").replaceChildren(...list.items.map((scan) => make("tr", { "data-id": scan.id },
    cell("Scan", text(scan.name)),
    cell("Date", date(scan.created_at)),
    cell("Score", scan.score),
    cell("Result", tag(scan.band, BAND_TEXT[scan.band])),
    cell("Note", scan.note ?? "Complete"),
    cell("Actions", make("div", { class: "actions" },
      make("button", { type: "button", "aria-label": `Open ${scan.name}, ${date(scan.created_at)}`, onclick: () => openScan(scan.id, { focus: true }).catch(pageError) }, "Open"),
      make("button", { type: "button", "aria-label": `Delete ${scan.name}, ${date(scan.created_at)}`, onclick: () => askDelete(scan) }, "Delete"))))));
  markCurrent();
  showPages($("history-pages"), list, (offset) => {
    state.history = offset;
    return showPast().then(() => $("history-title").focus());
  });
  state.trend = stats.trend;
  if (list.total) drawTrend();
  return list;
}

function markCurrent() {
  for (const row of $("history").children) {
    if (row.dataset.id === state.scan?.id) row.setAttribute("aria-current", "true");
    else row.removeAttribute("aria-current");
  }
}

let deleting = null;

function askDelete(scan) {
  deleting = scan;
  $("confirm-error").hidden = true;
  $("confirm-text").textContent = `“${scan.name}” from ${date(scan.created_at)} and its findings will be deleted. This cannot be undone.`;
  $("confirm").showModal(); // keeps the keyboard inside, and closes on Escape
  $("confirm-no").focus();
}

async function confirmDelete() {
  const scan = deleting;
  const button = $("confirm-yes");
  button.disabled = true;
  try {
    await api(`/scans/${encodeURIComponent(scan.id)}`, { method: "DELETE" }).catch((error) => {
      if (error.status !== 404) throw error; // already gone is fine
    });
    $("confirm").close();
    const wasOpen = state.scan?.id === scan.id;
    if (wasOpen) closeScan();
    const list = await showPast();
    if (wasOpen && list.items.length) await openScan(list.items[0].id);
    if (!list.total) $("empty").hidden = false;
    (list.total ? $("history-title") : $("files")).focus();
    announce("Scan deleted");
  } catch (error) {
    if ($("confirm").open) showError($("confirm-error"), error);
    else pageError(error);
  } finally {
    button.disabled = false;
  }
}

function closeScan() {
  state.request++;
  state.findingsRequest++;
  state.scan = null;
  $("result").hidden = true;
  history.replaceState(null, "", location.pathname);
}

/* --- charts --- */

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

function draw(id, config) {
  state.charts[id]?.destroy();
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.color = css("--muted");
  Chart.defaults.animation = false;
  config.options = { responsive: true, maintainAspectRatio: false, ...config.options };
  config.options.plugins = { legend: { display: false }, ...config.options.plugins };
  state.charts[id] = new Chart($(id), config);
}

function drawSeverity(scan) {
  const labels = [...SEVERITIES, "Unknown"];
  const counts = [...scan.breakdown.map((l) => l.findings), scan.unknown_checks];
  $("severity-chart").setAttribute("aria-label",
    `Bar chart. ${labels.map((l, i) => `${l}: ${counts[i]}`).join(", ")}.`);
  const valueLabels = {
    id: "valueLabels",
    afterDatasetsDraw(chart) {
      const { ctx } = chart;
      ctx.save();
      ctx.fillStyle = css("--ink");
      ctx.textBaseline = "middle";
      ctx.font = `600 13px ${Chart.defaults.font.family}`;
      chart.getDatasetMeta(0).data.forEach((bar, i) => ctx.fillText(counts[i].toLocaleString(), bar.x + 6, bar.y));
      ctx.restore();
    },
  };
  draw("severity-chart", {
    type: "bar",
    data: {
      labels: labels.map((l) => `${ICONS[l]} ${l}`),
      datasets: [{
        data: counts, maxBarThickness: 20, borderRadius: 4,
        backgroundColor: labels.map((l) => css(`--${l.toLowerCase()}`)),
      }],
    },
    options: {
      indexAxis: "y",
      layout: { padding: { right: 44 } },
      scales: {
        x: { beginAtZero: true, ticks: { precision: 0, maxTicksLimit: 5 }, grid: { color: css("--line") }, border: { display: false } },
        y: { grid: { display: false }, ticks: { color: css("--ink") } },
      },
      plugins: { tooltip: { callbacks: { label: (c) => ` ${plural(c.raw, "finding")}` } } },
    },
    plugins: [valueLabels],
  });
}

function drawTrend() {
  const points = state.trend;
  const unknown = points.map((p) => p.band === "Unknown");
  const sameDay = new Set(points.map((p) => new Date(p.created_at).toDateString())).size === 1;
  $("trend-chart").setAttribute("aria-label",
    `Line chart of the latest ${plural(points.length, "score")}, oldest first: ` +
    `${points.map((p) => (p.band === "Unknown" ? `${p.score} (unknown)` : p.score)).join(", ")}. The scan history below lists them.`);
  const color = css("--series");
  draw("trend-chart", {
    type: "line",
    data: {
      labels: points.map((p) => new Date(p.created_at).toLocaleString([], sameDay
        ? { hour: "2-digit", minute: "2-digit" } : { month: "short", day: "numeric" })),
      datasets: [{
        data: points.map((p) => p.score), borderColor: color, borderWidth: 2,
        pointStyle: unknown.map((u) => (u ? "triangle" : "circle")),
        pointRadius: unknown.map((u) => (u ? 7 : 4)), pointHoverRadius: 8, pointHitRadius: 14,
        pointBackgroundColor: unknown.map((u) => (u ? css("--surface") : color)),
        pointBorderColor: unknown.map((u) => (u ? css("--unknown") : css("--surface"))),
        pointBorderWidth: 2,
      }],
    },
    options: {
      clip: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        y: { min: 0, max: 100, ticks: { stepSize: 25 }, grid: { color: css("--line") }, border: { display: false } },
        x: { grid: { display: false }, ticks: { maxRotation: 0, autoSkipPadding: 16 } },
      },
      plugins: {
        tooltip: {
          displayColors: false,
          callbacks: {
            title: ([c]) => { const n = points[c.dataIndex].name; return n.length > 40 ? `${n.slice(0, 40)}…` : n; },
            label: (c) => `Score ${c.raw}, ${BAND_TEXT[points[c.dataIndex].band]}`,
            afterLabel: (c) => date(points[c.dataIndex].created_at),
          },
        },
      },
    },
  });
}

/* --- start --- */

function fillFilters(rules) {
  const options = (all, pairs) => [make("option", { value: "" }, all), ...pairs.map(([v, w]) => make("option", { value: v }, w))];
  $("f-severity").replaceChildren(...options("All severities", SEVERITIES.map((s) => [s, s])));
  $("f-rule").replaceChildren(...options("All rules", rules.map((r) => [r.id, `${r.id} ${r.title}`])));
  $("f-status").replaceChildren(...options("All statuses", [["fail", "Failed"], ["unknown", "Unknown"]]));
}

async function openFromAddress() {
  const id = /^#scan=([\w-]+)$/.exec(location.hash)?.[1];
  if (id && id !== state.scan?.id) await openScan(id);
}

async function start() {
  $("upload").addEventListener("submit", upload);
  setUpDrop();
  const refilter = () => { state.offset = 0; showFindings().catch(pageError); };
  $("filters").addEventListener("change", refilter);
  $("filters").addEventListener("submit", (e) => e.preventDefault());
  $("filters").querySelector("[type=reset]").addEventListener("click", () => setTimeout(refilter)); // after the reset
  $("confirm-no").addEventListener("click", () => $("confirm").close());
  $("confirm-yes").addEventListener("click", confirmDelete);
  window.addEventListener("popstate", () => openFromAddress().catch(pageError));
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
    if (state.scan) drawSeverity(state.scan);
    if (state.trend.length) drawTrend();
  });
  try {
    const [rules, ai] = await Promise.all([api("/rules"), api("/ai-review")]);
    fillFilters(rules);
    $("ask-ai").hidden = !ai.available;
    const list = await showPast();
    if (!list.total) {
      $("empty").hidden = false;
      return;
    }
    try {
      await openFromAddress();
    } catch (error) {
      if (error.status !== 404) throw error;
      history.replaceState(null, "", location.pathname);
      showError($("page-error"), new ApiError("That scan no longer exists."));
      return;
    }
    if (!state.scan) await openScan(list.items[0].id);
  } catch (error) {
    pageError(error);
  }
}

start();
