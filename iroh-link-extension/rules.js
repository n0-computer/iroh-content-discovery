export const DEFAULT_SETTINGS = { port: 45475 };

const DOMAINS = ["blake3.net", "pkarr.net"];

// One rule per link form: the label pattern under the public domain, and the
// local host and path built from its groups. Rule ids follow this order. Keys
// are z-base-32, which has no `-`, so a subdomain ends at the last `-`.
const FORMS = [
  { domain: "blake3.net", label: "([^./:@]+)", host: "blake3-\\1", path: "\\2" },
  { domain: "pkarr.net", label: "([^./:@-]+)", host: "pkarr-\\1", path: "\\2" },
  { domain: "pkarr.net", label: "([^./:@]+)-([^./:@-]+)", host: "\\1.pkarr-\\2", path: "\\3" },
  { domain: "pkarr.net", label: "[^./:@]+", host: "pkarr", path: "\\1", priority: 1 },
];

// Every id a version used, so upgrades remove the old rules.
export const RULE_IDS = [1, 2, 3, 4];
export const HOST_ORIGINS = DOMAINS.flatMap((name) => [
  `http://*.${name}/*`,
  `https://*.${name}/*`,
]);

// Firefox provides `browser`; Chrome and Brave only `chrome`.
export const api = globalThis.browser ?? globalThis.chrome;

export function validateSettings(settings) {
  if (!Number.isInteger(settings.port) || settings.port < 1 || settings.port > 65535) {
    throw new Error("Enter a port from 1 to 65535.");
  }
  // Drops the retired `enabled` field that older versions stored.
  return { port: settings.port };
}

export function makeRules(settings) {
  const { port } = validateSettings(settings);
  const resourceTypes = [
    "main_frame", "sub_frame", "stylesheet", "script", "image", "font",
    "object", "xmlhttprequest", "ping", "csp_report", "media", "other",
  ];
  return FORMS.map(({ domain, label, host, path, priority = 2 }, index) => ({
    id: index + 1,
    priority,
    action: {
      type: "redirect",
      redirect: { regexSubstitution: `http://${host}.localhost:${port}/${path}` },
    },
    condition: {
      // Keep the regex small enough for Chromium's compiled-rule limit.
      // The gateway validates the label's z32 alphabet and length.
      regexFilter: `^https?://${label}\\.${domain.replace(".", "\\.")}(?::[0-9]+)?/(.*)$`,
      isUrlFilterCaseSensitive: true,
      resourceTypes,
    },
  }));
}

export async function readSettings() {
  const { settings } = await api.storage.local.get("settings");
  return validateSettings(settings ?? DEFAULT_SETTINGS);
}

export async function applySettings(settings) {
  settings = validateSettings(settings);
  await api.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: RULE_IDS,
    addRules: makeRules(settings),
  });
  await api.storage.local.set({ settings });
}
