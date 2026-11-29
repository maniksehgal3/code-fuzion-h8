/**
 * Deterministically serializes a value into a canonical JSON string.
 *
 * Rules:
 * - Allowed types: safe integers, strings, booleans, null, arrays, plain objects.
 * - Strings and object keys are NFC-normalised.
 * - Object keys are sorted in UTF-16 code unit order (the default sort), not code point order.
 * - Rejects undefined, NaN, Infinity, decimals (non-integers), unsafe integers,
 *   functions, symbols, bigint, Date, Map, Set, class instances, circular references,
 *   and duplicate keys produced by NFC normalisation.
 * - Shared non-circular references along different branches are permitted.
 * - Array elements are preserved in index order; sparse holes throw as undefined.
 */
export function canonical(value: unknown): string {
  const seen = new Set<object>();
  return serialize(value, seen);
}

function serialize(value: unknown, seen: Set<object>): string {
  if (value === null) {
    return "null";
  }

  if (typeof value === "undefined") {
    throw new Error("Undefined values are not permitted in canonical JSON");
  }

  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }

  if (typeof value === "number") {
    if (Number.isNaN(value)) {
      throw new Error("NaN is not permitted in canonical JSON");
    }
    if (!Number.isFinite(value)) {
      throw new Error("Infinity is not permitted in canonical JSON");
    }
    if (!Number.isInteger(value)) {
      throw new Error("Decimals (non-integers) are not permitted in canonical JSON");
    }
    if (!Number.isSafeInteger(value)) {
      throw new Error("Unsafe integers are not permitted in canonical JSON");
    }
    // Normalize -0 to 0
    if (Object.is(value, -0)) {
      return "0";
    }
    return String(value);
  }

  if (typeof value === "string") {
    const normalized = value.normalize("NFC");
    return JSON.stringify(normalized);
  }

  if (typeof value === "bigint") {
    throw new Error("BigInt values are not permitted in canonical JSON");
  }

  if (typeof value === "symbol") {
    throw new Error("Symbol values are not permitted in canonical JSON");
  }

  if (typeof value === "function") {
    throw new Error("Function values are not permitted in canonical JSON");
  }

  if (typeof value === "object") {
    if (Array.isArray(value)) {
      if (seen.has(value)) {
        throw new Error("Circular reference detected in array");
      }
      seen.add(value);
      try {
        const elements: string[] = [];
        // Iterate by index so sparse array holes (e.g. [1, , 2]) evaluate to undefined and throw
        for (let i = 0; i < value.length; i++) {
          elements.push(serialize(value[i], seen));
        }
        return `[${elements.join(",")}]`;
      } finally {
        seen.delete(value);
      }
    }

    // Verify it is a plain object (prototype is Object.prototype or null)
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      if (value instanceof Date) {
        throw new Error("Date instances are not permitted in canonical JSON");
      }
      if (value instanceof Map) {
        throw new Error("Map instances are not permitted in canonical JSON");
      }
      if (value instanceof Set) {
        throw new Error("Set instances are not permitted in canonical JSON");
      }
      throw new Error("Class instances and non-plain objects are not permitted in canonical JSON");
    }

    // Check for symbol keys
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new Error("Symbol keys are not permitted in canonical JSON");
    }

    if (seen.has(value)) {
      throw new Error("Circular reference detected in object");
    }
    seen.add(value);
    try {
      const rawKeys = Object.keys(value);
      const normalizedKeyMap = new Map<string, string>();

      for (const rawKey of rawKeys) {
        const normKey = rawKey.normalize("NFC");
        if (normalizedKeyMap.has(normKey)) {
          throw new Error(`Duplicate object key after NFC normalisation: "${normKey}"`);
        }
        normalizedKeyMap.set(normKey, rawKey);
      }

      // Keys are sorted in UTF-16 code unit order (the default sort), not code point order
      const sortedNormKeys = Array.from(normalizedKeyMap.keys()).sort();
      const entries: string[] = [];

      for (const normKey of sortedNormKeys) {
        const rawKey = normalizedKeyMap.get(normKey)!;
        const serializedValue = serialize((value as Record<string, unknown>)[rawKey], seen);
        entries.push(`${JSON.stringify(normKey)}:${serializedValue}`);
      }

      return `{${entries.join(",")}}`;
    } finally {
      seen.delete(value);
    }
  }

  throw new Error(`Unsupported value type: ${typeof value}`);
}
