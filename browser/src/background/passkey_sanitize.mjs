/**
 * Strict payload sanitizers for WebAuthn passkey requests and desktop edit metadata drafts.
 */

const ALLOWED_PASSKEY_UV = new Set(["required", "preferred", "discouraged"]);
const ALLOWED_PERSIST_MODES = new Set(["ephemeral", "create_new", "attach_existing"]);
const MAX_CREDENTIAL_ID_LIST_LEN = 128;
const PASSKEY_CREATE_FIELDS = [
  "rp_id",
  "rp_name",
  "user_id",
  "user_name",
  "user_display_name",
  "challenge",
  "origin",
];
const PASSKEY_ASSERT_FIELDS = ["rp_id", "challenge", "origin"];

export function sanitizeDraftMetadata(raw) {
  const mode = raw?.mode === "update" ? "update" : "save";
  return {
    mode,
    url: typeof raw?.url === "string" ? raw.url : "",
    origin: typeof raw?.origin === "string" ? raw.origin : "",
    title: typeof raw?.title === "string" ? raw.title : "",
    username: typeof raw?.username === "string" ? raw.username : "",
    has_password: Boolean(raw?.has_password ?? raw?.hasPassword),
  };
}

export function sanitizeStringArray(raw) {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out = [];
  for (const entry of raw) {
    if (typeof entry === "string" && entry.length > 0) {
      out.push(entry);
      if (out.length >= MAX_CREDENTIAL_ID_LIST_LEN) break;
    }
  }
  return out;
}

export function sanitizePasskeyPayload(req, action = "assert") {
  if (typeof req !== "object" || req === null || Array.isArray(req)) {
    throw new TypeError("passkey request payload must be an object");
  }
  if (action !== "create" && action !== "assert") {
    throw new TypeError(`unsupported passkey action: ${String(action)}`);
  }

  const out = {};
  const fields =
    action === "create" ? PASSKEY_CREATE_FIELDS : PASSKEY_ASSERT_FIELDS;
  for (const field of fields) {
    if (typeof req[field] === "string") {
      out[field] = req[field];
    }
  }

  if (typeof out.rp_id !== "string" || out.rp_id.length === 0) {
    throw new TypeError("passkey rp_id must be a non-empty string");
  }
  if (typeof out.challenge !== "string" || out.challenge.length === 0) {
    throw new TypeError("passkey challenge must be a non-empty string");
  }
  if (action === "create" && (typeof out.user_id !== "string" || out.user_id.length === 0)) {
    throw new TypeError("passkey user_id must be a non-empty string");
  }

  if (action === "assert") {
    out.credential_id =
      typeof req.credential_id === "string" && req.credential_id.length > 0
        ? req.credential_id
        : null;
    const allowIds = sanitizeStringArray(req.allow_credential_ids);
    if (allowIds.length > 0) {
      out.allow_credential_ids = allowIds;
    }
  } else {
    const excludeIds = sanitizeStringArray(req.exclude_credential_ids);
    if (excludeIds.length > 0) {
      out.exclude_credential_ids = excludeIds;
    }
    if (req.persist_mode !== undefined && req.persist_mode !== null) {
      if (
        typeof req.persist_mode !== "string" ||
        !ALLOWED_PERSIST_MODES.has(req.persist_mode)
      ) {
        throw new TypeError(`invalid persist_mode value: ${String(req.persist_mode)}`);
      }
      out.persist_mode = req.persist_mode;
      if (req.persist_mode === "create_new" && typeof req.item_name === "string") {
        const trimmed = req.item_name.trim();
        if (trimmed.length > 0) {
          out.item_name = trimmed;
        }
      } else if (req.persist_mode === "attach_existing") {
        if (typeof req.cipher_id !== "string" || req.cipher_id.trim().length === 0) {
          throw new TypeError("attach_existing requires non-empty cipher_id");
        }
        out.cipher_id = req.cipher_id.trim();
      }
    }
  }

  if (req.user_verification === undefined || req.user_verification === null) {
    out.user_verification = "preferred";
  } else if (
    typeof req.user_verification === "string" &&
    ALLOWED_PASSKEY_UV.has(req.user_verification)
  ) {
    out.user_verification = req.user_verification;
  } else {
    throw new TypeError(`invalid user_verification value: ${String(req.user_verification)}`);
  }

  return out;
}
