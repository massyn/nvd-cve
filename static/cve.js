// Render one CVE record from massyn/nvd-cve, chosen by cve.html?id=CVE-YYYY-NNNN.
// Record text is third-party data: it is only ever added as text nodes, never as HTML.
(function () {
  const DATABASE_URL = "https://raw.githubusercontent.com/massyn/nvd-cve/refs/heads/main/database";
  const NVD_URL = "https://nvd.nist.gov/vuln/detail/";
  const SEVERITY_CLASSES = {
    CRITICAL: "text-bg-danger",
    HIGH: "text-bg-warning",
    MEDIUM: "text-bg-info",
    LOW: "text-bg-primary",
  };
  const METRIC_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];

  const page = document.getElementById("cve");

  function el(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children.filter((child) => child !== null && child !== undefined && child !== ""));
    return node;
  }

  function link(url, text) {
    if (!/^(https?|ftp):\/\//i.test(url)) return el("span", "", text);
    const anchor = el("a", "", text);
    anchor.href = url;
    anchor.target = "_blank";
    anchor.rel = "noopener noreferrer";
    return anchor;
  }

  function card(title, ...children) {
    return el("div", "card mb-4", el("div", "card-body", el("h2", "h5 card-title", title), ...children));
  }

  function table(headings, rows) {
    const head = el("thead", "sticky-top", el("tr", "", ...headings.map((heading) => el("th", "", heading))));
    const body = el("tbody", "", ...rows.map((row) => el("tr", "", ...row.map((cell) => el("td", "text-break", cell)))));
    const wrapper = el("div", "table-responsive", el("table", "table table-sm align-middle mb-0", head, body));
    wrapper.style.maxHeight = "28rem";
    return wrapper;
  }

  // NVD timestamps are UTC without a zone suffix.
  function formatDate(value) {
    return value ? `${value.replace("T", " ").slice(0, 16)} UTC` : "N/A";
  }

  function recordUrl(cveId) {
    const [, year, sequence] = cveId.split("-");
    return `${DATABASE_URL}/${year}/${Math.floor(Number(sequence) / 1000)}xxx/${cveId}.json`;
  }

  function severityBadge(score, severity) {
    const className = SEVERITY_CLASSES[severity] || "text-bg-secondary";
    return el("span", `badge ${className}`, `${score} ${severity || ""}`.trim());
  }

  // One score only: the newest CVSS version on the record, preferring the primary source.
  function bestMetric(metrics) {
    const entries = METRIC_KEYS.map((key) => metrics[key] || []).find((list) => list.length);
    return entries ? entries.find((entry) => entry.type === "Primary") || entries[0] : null;
  }

  function parseVector(vector) {
    return Object.fromEntries((vector || "").split("/").map((part) => part.split(":")));
  }

  // Red means reachable over a network and blue means it is not. Never green: neither is good news.
  const REACH = {
    N: ["text-bg-danger", "🌐", "Network", "Can be attacked over the network"],
    A: ["text-bg-danger", "📶", "Nearby network", "Attacker must be on the same network"],
    L: ["text-bg-primary", "💻", "Local", "Attacker needs access to the machine"],
    P: ["text-bg-primary", "🔌", "Physical", "Attacker must touch the device"],
  };

  // Answer [question, icon, answer] in plain words. A metric the vector lacks gets no tile.
  function attackAnswers(vector, version) {
    const answers = [];
    const add = (question, choice) => {
      if (choice) answers.push([question, ...choice]);
    };
    // Version 4 splits complexity in two: AC, and AT for conditions that must already exist.
    const complex = vector.AC === "H" || vector.AT === "P";
    add("How hard is it?", complex ? ["🧩", "Complex"]
      : { L: ["⚡", "Simple"], M: ["⚙️", "Moderate"] }[vector.AC]);
    if (version === "2.0") {
      add("Login needed?", { N: ["🔓", "No"], S: ["🔑", "Yes"], M: ["🔑", "Yes, more than once"] }[vector.Au]);
    } else {
      add("Login needed?", { N: ["🔓", "No"], L: ["🔑", "Yes, any user"], H: ["🔐", "Yes, an admin"] }[vector.PR]);
      add("Victim has to act?", vector.UI === "N" ? ["🤖", "No"] : vector.UI && ["🖱️", "Yes"]);
    }
    return answers;
  }

  function impactChips(vector, version) {
    const levels = version === "2.0" ? { C: "Fully", P: "Partly" } : { H: "Fully", L: "Partly" };
    // Version 4 names the impacts VC, VI and VA for the vulnerable system.
    return [["Data can be read", "C"], ["Data can be changed", "I"], ["Service can be disrupted", "A"]]
      .map(([label, code]) => {
        const level = levels[vector[version === "4.0" ? `V${code}` : code]];
        return level
          ? el("span", "badge text-bg-dark fs-6 fw-normal", `${label}: ${level.toLowerCase()}`)
          : null;
      })
      .filter(Boolean);
  }

  function attackCard(metrics) {
    const entry = bestMetric(metrics);
    if (!entry) return null;
    const data = entry.cvssData || {};
    const vector = parseVector(data.vectorString);
    const tile = (className, icon, question, answer, note) =>
      el("div", "col", el("div", `rounded-3 p-3 h-100 text-center ${className}`,
        el("div", "display-5", icon),
        el("div", "small", question),
        el("div", "fs-4 fw-bold", answer),
        note ? el("div", "small", note) : null));
    const reach = REACH[vector.AV];
    const tiles = [
      reach ? tile(reach[0], reach[1], "Where from?", reach[2], reach[3]) : null,
      ...attackAnswers(vector, data.version).map(([question, icon, answer]) =>
        tile("border bg-body", icon, question, answer)),
    ].filter(Boolean);
    const chips = impactChips(vector, data.version);
    return card("How bad is it?",
      el("p", "", severityBadge(data.baseScore, data.baseSeverity || entry.baseSeverity)),
      el("div", "row row-cols-2 row-cols-md-4 g-2 mb-3", ...tiles),
      chips.length ? el("div", "d-flex flex-wrap gap-2", ...chips) : null);
  }

  function exploitationCard(cve) {
    const items = [];
    if (cve.cisaExploitAdd) {
      items.push(el("p", "fw-semibold text-danger",
        `Known exploited: added to CISA KEV on ${cve.cisaExploitAdd}, action due ${cve.cisaActionDue || "N/A"}.`));
      if (cve.cisaRequiredAction) items.push(el("p", "", cve.cisaRequiredAction));
    }
    const ssvc = ((cve.metrics || {}).ssvcV203 || [])[0];
    if (ssvc) {
      const options = Object.assign({}, ...(ssvc.ssvcData.options || []));
      items.push(el("p", "mb-0", `SSVC exploitation: ${options.exploitation || "N/A"}, `
        + `automatable: ${options.automatable || "N/A"}, technical impact: ${options.technicalImpact || "N/A"}.`));
    }
    return items.length ? card("Exploitation", ...items) : null;
  }

  function versionRange(version) {
    let text = version.version || "";
    // "*" means the range has no upper bound.
    if (version.lessThan === "*") text += " and later";
    else if (version.lessThan) text += ` to before ${version.lessThan}`;
    if (version.lessThanOrEqual) text += ` to ${version.lessThanOrEqual}`;
    return `${text}: ${version.status || "N/A"}`;
  }

  function affectedCard(cve) {
    const rows = (cve.affected || []).flatMap((affected) => affected.affectedData || []).map((data) => [
      data.vendor || "",
      [data.product, data.packageName].filter(Boolean).join(" / "),
      el("div", "", ...(data.versions || []).map((version) => el("div", "", versionRange(version)))),
      data.defaultStatus || "",
    ]);
    return rows.length ? card("Affected products", table(["Vendor", "Product", "Versions", "Default"], rows)) : null;
  }

  function cpeMatches(nodes) {
    return (nodes || []).flatMap((node) => [...(node.cpeMatch || []), ...cpeMatches(node.children)]);
  }

  function cpeCard(cve) {
    const rows = (cve.configurations || []).flatMap((config) => cpeMatches(config.nodes)).map((match) => {
      const range = [
        match.versionStartIncluding && `from ${match.versionStartIncluding}`,
        match.versionStartExcluding && `after ${match.versionStartExcluding}`,
        match.versionEndIncluding && `up to ${match.versionEndIncluding}`,
        match.versionEndExcluding && `before ${match.versionEndExcluding}`,
      ].filter(Boolean).join(", ");
      return [el("code", "", match.criteria || ""), range, match.vulnerable ? "Yes" : "No"];
    });
    return rows.length ? card("CPE matches", table(["CPE", "Version range", "Vulnerable"], rows)) : null;
  }

  function render(cve, sourceUrl) {
    const description = (cve.descriptions || []).find((entry) => entry.lang === "en");
    const weaknesses = [...new Set((cve.weaknesses || [])
      .flatMap((weakness) => weakness.description || [])
      .map((entry) => entry.value))];
    const references = (cve.references || []).map((reference) =>
      el("li", "text-break mb-1", link(reference.url, reference.url), " ",
        ...(reference.tags || []).map((tag) => el("span", "badge text-bg-light me-1", tag))));

    const sections = [
      el("h1", "mb-2", cve.id),
      el("p", "text-muted",
        `${cve.vulnStatus || "N/A"}. Published ${formatDate(cve.published)}, `
        + `last modified ${formatDate(cve.lastModified)}.`),
      el("p", "", link(NVD_URL + cve.id, "View on NVD"), " · ", link(sourceUrl, "Raw JSON")),
      card("Description", el("p", "mb-0", description ? description.value : "No description.")),
      affectedCard(cve),
      attackCard(cve.metrics || {}),
      exploitationCard(cve),
      weaknesses.length ? card("Weaknesses", el("p", "mb-0", weaknesses.join(", "))) : null,
      cpeCard(cve),
      references.length ? card("References", el("ul", "mb-0", ...references)) : null,
    ];
    page.replaceChildren(...sections.filter(Boolean));
  }

  function showError(message, cveId) {
    page.replaceChildren(el("h1", "h3", cveId || "CVE"), el("p", "", message));
    if (cveId) page.append(el("p", "", link(NVD_URL + cveId, "Look it up on NVD")));
  }

  async function load() {
    const requested = (new URLSearchParams(location.search).get("id") || "").trim().toUpperCase();
    if (!requested) return;
    // Accept the number with or without its "CVE-" prefix.
    const cveId = requested.startsWith("CVE-") ? requested : `CVE-${requested}`;
    document.getElementById("cve-id").value = cveId;
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) {
      showError("That is not a CVE number. Use the form CVE-YYYY-NNNN.");
      return;
    }
    page.replaceChildren(el("p", "text-muted", "Loading the CVE record…"));
    document.title = `${cveId}: CVE Remediation Snapshot`;

    const url = recordUrl(cveId);
    try {
      const response = await fetch(url);
      if (response.status === 404) {
        showError("This CVE is not in the database.", cveId);
        return;
      }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      render((await response.json()).cve, url);
    } catch (error) {
      console.error("Could not load", url, error);
      showError("The CVE record could not be loaded. Try again later.", cveId);
    }
  }

  load();
})();
