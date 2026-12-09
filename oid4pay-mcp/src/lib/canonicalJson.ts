// Canonical JSON serialisation shared by every signature and digest
// input the agent produces.
//
// Two implementations of the same logical document have to emit the
// same bytes or the verifier on the other side rejects a valid
// payload. The shape is:
//
//   - object keys sorted at every nesting level
//   - tight separators, no whitespace
//   - UTF-8, with codepoints at or above U+0080 emitted raw rather
//     than escaped
//
// `JSON.stringify` on a string already produces exactly the escape set
// this canonical form needs, so scalars delegate to it.

export function canonicalJsonValue(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("canonical JSON cannot contain a non-finite number");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJsonValue(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const members = keys.map(
      (k) => `${JSON.stringify(k)}:${canonicalJsonValue(obj[k])}`,
    );
    return `{${members.join(",")}}`;
  }
  throw new Error(`canonical JSON cannot serialise a ${typeof value} value`);
}

export function canonicalJsonBytes(value: unknown): Buffer {
  return Buffer.from(canonicalJsonValue(value), "utf-8");
}
