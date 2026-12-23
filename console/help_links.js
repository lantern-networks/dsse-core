"use strict";

// Every screen has a "?" beside its title that opens its help page on the company site, for the release this Console
// was built from, so a reader sees the help for the version in front of them, in the screen's language:
// https://lantern-networks.co.jp/help/<version>/<page>/ in English, /ja/help/<version>/<page>/ in Japanese. The site
// publishes each release's help from docs/help/ and docs/help/ja/ of that release (owner's decision, 12-14: the help
// is part of the screens, published in both languages, and read where readers already come). A Console without a
// stamped release opens the latest help (/help/<page>). One page per navigation entry; the table below is checked against the navigation and the pages by tests.
const HELP_PAGES = {
  "overview": "overview", "operator-home": "operator-overview", "operators": "operators", "tenants": "tenants",
  "administrators": "administrators", "eastwest-rules": "connector-access", "egress-rules": "internet-access",
  "effective-policy": "policy-decision-check", "inspection-posture": "inspection-settings",
  "dlp-findings": "dlp-findings", "sensitive-data": "sensitive-data", "dlp-policies": "dlp-policies",
  "assets": "groups-and-services", "internal-cas": "internal-site-certificates", "pinned-sites": "sites-to-bypass",
  "predefined-catalog": "built-in-bypass-list", "idp": "idp-integration", "grants": "access-approvals",
  "swg": "saas-tenant-restriction", "dns": "dns-filtering", "serverinit": "incoming-connections", "vlan": "networks",
  "apps": "applications", "enrolled": "devices", "operator-access": "operator-access",
  "tenant-settings": "tenant-settings", "licensing": "licensing-and-seats", "sites": "sites",
  "agents": "agent-releases", "enrolment-tokens": "enrolment-tokens", "agent-profile": "device-configuration",
  "certs": "certificates", "steerexcl": "steering-exclusions", "identities": "people-and-service-accounts",
  "aiusage": "ai-service-usage", "audit": "logs-and-audit", "tokens": "api-tokens-and-roles",
};

const HELP_SITE = "https://lantern-networks.co.jp";

// helpURL is the help page of a navigation entry, at this release's tag, in the given language (the screen's when
// omitted); "" for an entry with no page.
function helpURL(groupId, language) {
  const page = HELP_PAGES[groupId];
  if (!page) return "";
  const release = String((typeof window !== "undefined" && window.DSSE_RELEASE) || "").trim();
  const version = /^\d+\.\d+\.\d+$/.test(release) ? release + "/" : "";
  const current = language || (typeof lang !== "undefined" ? lang : "en");
  return HELP_SITE + (current === "ja" ? "/ja" : "") + "/help/" + version + page + "/";
}

// attachHelpLink puts the "?" beside the screen's title, once. A screen that draws its title later is left as it
// is rather than given a link in the wrong place.
//
// Many screens draw their title again when they are reloaded or a tab is chosen, which took the "?" away with the
// old title: the content is watched while the screen is open, and a new title is given its "?" as it appears.
let helpTitleWatch = null;
function attachHelpLink(content, groupId) {
  const url = helpURL(groupId);
  if (helpTitleWatch) { helpTitleWatch.disconnect(); helpTitleWatch = null; }
  if (!url || !content) return;
  addHelpLink(content, groupId, url);
  if (typeof MutationObserver !== "function") return;
  helpTitleWatch = new MutationObserver(() => addHelpLink(content, groupId, helpURL(groupId)));
  helpTitleWatch.observe(content, { childList: true, subtree: true });
}

function addHelpLink(content, groupId, url) {
  const title = content.querySelector(".ui-view-title, .group-title");
  if (!title || title.querySelector("[data-help-link]")) return;
  title.appendChild(document.createTextNode(" "));
  title.appendChild(el("a", { "data-help-link": "1", "data-help-group": groupId, class: "ui-help-link", href: url, target: "_blank", rel: "noopener noreferrer",
    title: bl({ en: "Help for this screen", ja: "この画面のヘルプ" }), "aria-label": bl({ en: "Help for this screen", ja: "この画面のヘルプ" }), text: "?" }));
}

// refreshHelpLinks points every "?" on the page at the help in the language just chosen: switching the language
// does not redraw the screen, and a Japanese reader must not be sent to the English page (or the other way round).
function refreshHelpLinks() {
  if (typeof document === "undefined") return;
  document.querySelectorAll("[data-help-link]").forEach((a) => {
    const url = helpURL(a.getAttribute("data-help-group"));
    if (url) a.setAttribute("href", url);
    const label = bl({ en: "Help for this screen", ja: "この画面のヘルプ" });
    a.setAttribute("title", label);
    a.setAttribute("aria-label", label);
  });
}
