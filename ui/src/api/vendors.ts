/**
 * Runtime checks for the Hub's vendor endpoints (#635): `GET /api/v1/vendors` and
 * `GET /api/v1/vendors/{id}/catalog`. The Hub's JSON is untrusted input here: a value with the
 * wrong shape throws `MalformedVendorResponseError` instead of reaching a menu.
 *
 * Optional contract fields follow the `Catalog` contract's defaults when they are missing (a
 * list reads as empty, a flag as `false`, an option as `null`); a field with the wrong type is
 * malformed.
 *
 * Enum values that a newer Hub can add are tolerated, never fatal:
 * - an unknown `colour` becomes `FALLBACK_COLOUR_TOKEN` (a neutral colour);
 * - an unknown capability, provenance `source` or error `kind` is kept as its string;
 * - an unknown permission posture is left out of `permission_modes`, because FerroDeck cannot
 *   offer a posture it cannot launch with;
 * - a permission preset with an unknown posture, sandbox, rules or `unenforced_defaults` value
 *   is left out of `permission_presets`, for the same reason. A preset's `rules` may be missing
 *   or `null`: the vendor's default rules apply. A missing `unenforced_defaults` reads as
 *   `refuse`.
 *
 * Two permission presets with one id leave `permission_presets` empty (fail closed): FerroDeck
 * sends a preset by id, so it cannot tell which of the two the Hub would launch. The dialog then
 * offers only its Advanced controls for that vendor.
 *
 * The size limits of `VendorCatalog::validate` (components/FerroHost/contracts/src/catalog.rs) apply here
 * too: a catalog over a limit is malformed.
 */
import {
  COLOUR_TOKENS,
  FALLBACK_COLOUR_TOKEN,
  type ColourToken,
  type EffortOption,
  type InteractiveOperationCapability,
  type InteractiveOperationSupport,
  type ModelOption,
  type PermissionModeOption,
  type PermissionPosture,
  type PermissionPreset,
  type Provenance,
  type RulePreset,
  type SandboxChoice,
  type UnenforcedDefaults,
  type VendorCatalogError,
  type VendorCatalogResponse,
  type VendorSummary,
  type VendorsResponse,
} from "../types/api";

/** `MAX_MODELS` in components/FerroHost/contracts/src/catalog.rs. */
export const MAX_MODELS = 256;
/** `MAX_EFFORTS_PER_MODEL` in the contract. */
export const MAX_EFFORTS_PER_MODEL = 32;
/** `MAX_SELECTABLE_WINDOWS` in the contract. */
export const MAX_SELECTABLE_WINDOWS = 32;
/** `MAX_PERMISSION_PRESETS` in the contract. */
export const MAX_PERMISSION_PRESETS = 8;
/** `MAX_ID_BYTES` in the contract: the UTF-8 length of a model, effort or preset id. */
export const MAX_ID_BYTES = 128;
/** `MAX_LABEL_BYTES` in the contract: the UTF-8 length of a model, effort or preset label. */
export const MAX_LABEL_BYTES = 256;
/** `MAX_DESCRIPTION_BYTES` in the contract: the UTF-8 length of a preset description. */
export const MAX_DESCRIPTION_BYTES = 512;

// Rust's `char::is_whitespace` (Unicode White_Space), which `str::trim` removes. JavaScript's
// `trim` differs: it removes U+FEFF and keeps U+0085.
const RUST_WHITESPACE =
  "\t\n\u000b\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000";
const RUST_TRIM = new RegExp(`^[${RUST_WHITESPACE}]+|[${RUST_WHITESPACE}]+$`, "g");

/**
 * The id the Hub keys a vendor by: `vendor_id.trim().to_ascii_lowercase()` in Rust. Only A-Z
 * fold; other letters keep their case, as on the Hub. Can be empty.
 */
export function canonicalVendorId(vendorId: string): string {
  return vendorId.replace(RUST_TRIM, "").replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/** The length of `value` in UTF-8 bytes, as Rust's `str::len` counts it. */
export function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
  }
  return bytes;
}

/** A vendor endpoint answered 200 with JSON that does not match the contract. */
export class MalformedVendorResponseError extends Error {
  constructor(endpoint: string, problem: string) {
    super(`Invalid ${endpoint} response: ${problem}`);
    this.name = "MalformedVendorResponseError";
  }
}

const KNOWN_POSTURES: readonly PermissionPosture[] = [
  "ask",
  "accept-edits",
  "auto",
  "plan",
  "bypass",
];

const KNOWN_SANDBOX_CHOICES: readonly SandboxChoice[] = ["off", "vendor-default"];

const KNOWN_RULE_PRESETS: readonly RulePreset[] = [
  "read-only",
  "workspace",
  "workspace-web",
  "custom",
];

const KNOWN_UNENFORCED_DEFAULTS: readonly UnenforcedDefaults[] = ["refuse", "acknowledge"];

type Raw = Record<string, unknown>;

function isObject(value: unknown): value is Raw {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

/** Field checks for one response. The first problem throws, naming the field that broke. */
class Checker {
  constructor(private readonly endpoint: string) {}

  fail(path: string, expected: string): never {
    throw new MalformedVendorResponseError(this.endpoint, `\`${path}\` must be ${expected}`);
  }

  object(value: unknown, path: string): Raw {
    return isObject(value) ? value : this.fail(path, "an object");
  }

  id(value: unknown, path: string): string {
    return typeof value === "string" && value.trim().length > 0
      ? value
      : this.fail(path, "a nonempty string");
  }

  string(value: unknown, path: string): string {
    return typeof value === "string" ? value : this.fail(path, "a string");
  }

  optionalString(value: unknown, path: string): string | null {
    return value === undefined || value === null ? null : this.string(value, path);
  }

  flag(value: unknown, path: string): boolean {
    if (value === undefined) return false;
    return typeof value === "boolean" ? value : this.fail(path, "a boolean");
  }

  list(value: unknown, path: string, max = Infinity): unknown[] {
    if (value === undefined) return [];
    if (!Array.isArray(value)) this.fail(path, "an array");
    return value.length <= max ? value : this.fail(path, `an array of at most ${max} items`);
  }

  /** A string of at most `maxBytes` UTF-8 bytes. */
  bounded(value: string, path: string, maxBytes: number): string {
    return utf8ByteLength(value) <= maxBytes
      ? value
      : this.fail(path, `at most ${maxBytes} bytes long`);
  }

  /** A JSON-safe integer at or above `min`. */
  integer(value: unknown, path: string, min: number): number {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= min
      ? value
      : this.fail(path, `an integer of at least ${min}`);
  }

  optionalInteger(value: unknown, path: string, min: number): number | null {
    return value === undefined || value === null ? null : this.integer(value, path, min);
  }
}

/** A colour token this build knows, or the neutral fallback. */
export function normalizeColourToken(value: unknown): ColourToken {
  return typeof value === "string" && (COLOUR_TOKENS as readonly string[]).includes(value)
    ? (value as ColourToken)
    : FALLBACK_COLOUR_TOKEN;
}

const KNOWN_OPERATION_CAPABILITIES: readonly InteractiveOperationCapability[] = [
  "supported",
  "unsupported",
  "unproven",
];

function parseOperationCapability(
  c: Checker,
  raw: unknown,
  path: string,
): InteractiveOperationCapability {
  const value = c.id(raw, path);
  if ((KNOWN_OPERATION_CAPABILITIES as readonly string[]).includes(value)) {
    return value as InteractiveOperationCapability;
  }
  return "unproven";
}

function parseOperationSupport(
  c: Checker,
  raw: unknown,
  path: string,
): InteractiveOperationSupport | null {
  if (raw === undefined || raw === null) return null;
  const obj = c.object(raw, path);
  return {
    approvals: parseOperationCapability(c, obj.approvals, `${path}.approvals`),
    interrupt: parseOperationCapability(c, obj.interrupt, `${path}.interrupt`),
    reset: parseOperationCapability(c, obj.reset, `${path}.reset`),
    compact: parseOperationCapability(c, obj.compact, `${path}.compact`),
    thread_identity: parseOperationCapability(c, obj.thread_identity, `${path}.thread_identity`),
    usage: parseOperationCapability(c, obj.usage, `${path}.usage`),
  };
}

/** Parse `GET /api/v1/vendors`. Throws `MalformedVendorResponseError` on a malformed body. */
export function parseVendorsResponse(raw: unknown): VendorsResponse {
  const c = new Checker("vendor list");
  const body = c.object(raw, "body");
  if (!Array.isArray(body.vendors)) c.fail("vendors", "an array");
  const vendors = (body.vendors as unknown[]).map((entry, i): VendorSummary => {
    const at = `vendors[${i}]`;
    const v = c.object(entry, at);
    return {
      id: c.id(v.id, `${at}.id`),
      label: c.string(v.label, `${at}.label`),
      colour: normalizeColourToken(v.colour),
      capabilities: c
        .list(v.capabilities, `${at}.capabilities`)
        .map((cap, j) => c.string(cap, `${at}.capabilities[${j}]`)),
      ...(v.google_remote_control === undefined
        ? {}
        : { google_remote_control: c.flag(v.google_remote_control, `${at}.google_remote_control`) }),
      ...(v.acp_supported === undefined
        ? {}
        : { acp_supported: c.flag(v.acp_supported, `${at}.acp_supported`) }),
      ...(v.acp_production_admitted === undefined
        ? {}
        : {
            acp_production_admitted: c.flag(
              v.acp_production_admitted,
              `${at}.acp_production_admitted`,
            ),
          }),
      ...(v.acp_operation_support === undefined
        ? {}
        : {
            acp_operation_support: parseOperationSupport(
              c,
              v.acp_operation_support,
              `${at}.acp_operation_support`,
            ),
          }),
    };
  });
  return { vendors };
}

function parseProvenance(c: Checker, raw: unknown, path: string): Provenance {
  const p = c.object(raw, path);
  return {
    source: c.id(p.source, `${path}.source`),
    observed_at_ms: c.optionalInteger(p.observed_at_ms, `${path}.observed_at_ms`, 0),
    max_age_ms: c.optionalInteger(p.max_age_ms, `${path}.max_age_ms`, 0),
  };
}

function parseEffort(c: Checker, raw: unknown, path: string): EffortOption {
  const e = c.object(raw, path);
  return {
    id: c.bounded(c.id(e.id, `${path}.id`), `${path}.id`, MAX_ID_BYTES),
    label: optionalLabel(c, e.label, `${path}.label`),
  };
}

function optionalLabel(
  c: Checker,
  raw: unknown,
  path: string,
  maxBytes: number = MAX_LABEL_BYTES,
): string | null {
  const label = c.optionalString(raw, path);
  return label === null ? null : c.bounded(label, path, maxBytes);
}

function parseModel(c: Checker, raw: unknown, path: string): ModelOption {
  const m = c.object(raw, path);
  return {
    id: c.bounded(c.id(m.id, `${path}.id`), `${path}.id`, MAX_ID_BYTES),
    label: optionalLabel(c, m.label, `${path}.label`),
    is_default: c.flag(m.is_default, `${path}.is_default`),
    efforts: c
      .list(m.efforts, `${path}.efforts`, MAX_EFFORTS_PER_MODEL)
      .map((effort, i) => parseEffort(c, effort, `${path}.efforts[${i}]`)),
    default_effort: c.optionalString(m.default_effort, `${path}.default_effort`),
    effort_required: c.flag(m.effort_required, `${path}.effort_required`),
    context_window: c.optionalInteger(m.context_window, `${path}.context_window`, 1),
    selectable_windows: c
      .list(m.selectable_windows, `${path}.selectable_windows`, MAX_SELECTABLE_WINDOWS)
      .map((w, i) => c.integer(w, `${path}.selectable_windows[${i}]`, 1)),
  };
}

/**
 * Keep the modes whose posture this client knows; drop the others. A dropped mode can be the
 * one with `is_default`, so the result can have no default mode. Consumers must handle that:
 * fall back to the first mode, or to the vendor's own default when no mode is left.
 */
function parsePermissionModes(c: Checker, raw: unknown): PermissionModeOption[] {
  const modes: PermissionModeOption[] = [];
  c.list(raw, "permission_modes").forEach((entry, i) => {
    const at = `permission_modes[${i}]`;
    const mode = c.object(entry, at);
    const posture = c.id(mode.posture, `${at}.posture`);
    const is_default = c.flag(mode.is_default, `${at}.is_default`);
    if ((KNOWN_POSTURES as readonly string[]).includes(posture)) {
      modes.push({ posture: posture as PermissionPosture, is_default });
    }
  });
  return modes;
}

/**
 * Keep the presets whose posture, sandbox, rules and unenforced-defaults value this client
 * knows; drop the others. A
 * dropped preset can be the one with `is_default`, so the result can have no default preset.
 * Every other field is checked as strictly as a model's: a missing id or label, or a value of
 * the wrong type, is malformed.
 *
 * When two entries have the same id (kept or dropped), every preset is dropped: the result is
 * empty. A preset is sent by id, so a duplicate id makes it unknown which entry the Hub launches.
 */
function parsePermissionPresets(c: Checker, raw: unknown): PermissionPreset[] {
  const presets: PermissionPreset[] = [];
  const ids = new Set<string>();
  let duplicate = false;
  c.list(raw, "permission_presets", MAX_PERMISSION_PRESETS).forEach((entry, i) => {
    const at = `permission_presets[${i}]`;
    const p = c.object(entry, at);
    const id = c.bounded(c.id(p.id, `${at}.id`), `${at}.id`, MAX_ID_BYTES);
    if (ids.has(id)) duplicate = true;
    ids.add(id);
    const label = c.bounded(c.id(p.label, `${at}.label`), `${at}.label`, MAX_LABEL_BYTES);
    const description = optionalLabel(
      c,
      p.description,
      `${at}.description`,
      MAX_DESCRIPTION_BYTES,
    );
    const posture = c.id(p.posture, `${at}.posture`);
    const sandbox = c.id(p.sandbox, `${at}.sandbox`);
    // Missing or `null`: the vendor's default rules.
    const rules = p.rules === undefined || p.rules === null ? null : c.id(p.rules, `${at}.rules`);
    // Missing: a Hub from before the field refuses unenforced defaults.
    const unenforced_defaults =
      p.unenforced_defaults === undefined
        ? "refuse"
        : c.id(p.unenforced_defaults, `${at}.unenforced_defaults`);
    const requires_confirmation = c.flag(p.requires_confirmation, `${at}.requires_confirmation`);
    const is_default = c.flag(p.is_default, `${at}.is_default`);
    if (
      (KNOWN_POSTURES as readonly string[]).includes(posture) &&
      (KNOWN_SANDBOX_CHOICES as readonly string[]).includes(sandbox) &&
      (rules === null || (KNOWN_RULE_PRESETS as readonly string[]).includes(rules)) &&
      (KNOWN_UNENFORCED_DEFAULTS as readonly string[]).includes(unenforced_defaults)
    ) {
      presets.push({
        id,
        label,
        description,
        posture: posture as PermissionPosture,
        sandbox: sandbox as SandboxChoice,
        rules: rules as RulePreset | null,
        unenforced_defaults: unenforced_defaults as UnenforcedDefaults,
        requires_confirmation,
        is_default,
      });
    }
  });
  return duplicate ? [] : presets;
}

function parseCatalogError(c: Checker, raw: unknown): VendorCatalogError | null {
  if (raw === undefined || raw === null) return null;
  const e = c.object(raw, "error");
  return { kind: c.id(e.kind, "error.kind"), message: c.string(e.message, "error.message") };
}

/**
 * Parse a 200 answer of `GET /api/v1/vendors/{id}/catalog`. Throws
 * `MalformedVendorResponseError` on a malformed body.
 *
 * A permission mode with an unknown posture is dropped, so `permission_modes` can have no mode
 * with `is_default` even when the Hub marked one. Consumers must then fall back to the first
 * mode, or to the vendor's own default when the list is empty. Likewise a permission preset with
 * an unknown posture, sandbox or rules value is dropped, so `permission_presets` can have no
 * default preset; and a list with a duplicate preset id is read as empty.
 *
 * `requested` is the canonical id that was asked for (see `canonicalVendorId`). When it is
 * given, a `vendor` that is not exactly that id is malformed: the Hub answers with the
 * canonical id of the vendor it looked up.
 */
export function parseVendorCatalogResponse(
  raw: unknown,
  requested?: string,
): VendorCatalogResponse {
  const c = new Checker("vendor catalog");
  const body = c.object(raw, "body");
  if (typeof body.stale !== "boolean") c.fail("stale", "a boolean");
  const vendor = c.id(body.vendor, "vendor");
  if (requested !== undefined && vendor !== requested) {
    c.fail("vendor", `the requested vendor \`${requested}\``);
  }
  return {
    vendor,
    stale: body.stale as boolean,
    error: parseCatalogError(c, body.error),
    models: c
      .list(body.models, "models", MAX_MODELS)
      .map((m, i) => parseModel(c, m, `models[${i}]`)),
    models_source: parseProvenance(c, body.models_source, "models_source"),
    permission_modes: parsePermissionModes(c, body.permission_modes),
    permission_presets: parsePermissionPresets(c, body.permission_presets),
    permission_source: parseProvenance(c, body.permission_source, "permission_source"),
  };
}
