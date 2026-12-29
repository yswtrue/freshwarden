/**
 * Origin and sender URL validation helpers for the MV3 background router.
 */

export function isUsableHttpOrigin(origin) {
  if (typeof origin !== "string" || origin.length === 0 || origin === "null") {
    return false;
  }
  try {
    const parsed = new URL(origin);
    return (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.origin === origin
    );
  } catch {
    return false;
  }
}

export function extractSenderOrigin(sender) {
  if (sender?.origin !== undefined) {
    return isUsableHttpOrigin(sender.origin) ? sender.origin : null;
  }
  if (typeof sender?.url === "string" && sender.url.length > 0) {
    try {
      const parsed = new URL(sender.url);
      if (isUsableHttpOrigin(parsed.origin)) {
        return parsed.origin;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function safeHostFromOrigin(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return origin || "站点";
  }
}

export function isExactOrigin(originA, originB) {
  if (!isUsableHttpOrigin(originA) || !isUsableHttpOrigin(originB)) {
    return false;
  }
  try {
    const urlA = new URL(originA);
    const urlB = new URL(originB);
    return urlA.origin === urlB.origin;
  } catch {
    return false;
  }
}

// Deprecated alias kept for callers/tests expecting the historical name; enforces exact origin match.
export const isSameSiteOrigin = isExactOrigin;

export function extractSenderUrl(sender) {
  const origin = extractSenderOrigin(sender);
  if (!origin) return null;
  if (typeof sender?.url === "string" && sender.url.length > 0) {
    try {
      const parsed = new URL(sender.url);
      if (parsed.origin !== origin) {
        return null;
      }
      return { url: sender.url, origin };
    } catch {
      return null;
    }
  }
  return { url: origin, origin };
}
