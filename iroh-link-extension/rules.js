export const DEFAULT_SETTINGS = { port: 45475 };

// One entry per link domain: the public name, and the label prefix the
// gateway serves it under, as `<prefix>-<label>.localhost`. Rule ids follow
// this order.
export const DOMAINS = [
  { name: "blake3.net", prefix: "blake3" },
  { name: "pkarr.net", prefix: "pkarr" },
];

// Rule 3 is retired, but stays listed so upgrades remove it.
export const RULE_IDS = [1, 2, 3];
export const HOST_ORIGINS = DOMAINS.flatMap(({ name }) => [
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
  return DOMAINS.map(({ name, prefix }, index) => ({
    id: index + 1,
    priority: 1,
    action: {
      type: "redirect",
      redirect: { regexSubstitution: `http://${prefix}-\\1.localhost:${port}/\\2` },
    },
    condition: {
      // Keep the regex small enough for Chromium's compiled-rule limit.
      // The gateway validates the label's z32 alphabet and length.
      regexFilter: `^https?://([^./:@]+)\\.${name.replace(".", "\\.")}(?::[0-9]+)?/(.*)$`,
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
