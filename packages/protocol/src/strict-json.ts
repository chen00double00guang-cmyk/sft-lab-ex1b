import { MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_METADATA_BYTES } from './constants.js';
import { ProtocolError, type JsonLimits, type JsonObject, type JsonValue } from './types.js';

const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

export function resolveJsonLimits(options: Partial<JsonLimits> = {}): JsonLimits {
  const limits = {
    maxBytes: options.maxBytes ?? MAX_METADATA_BYTES,
    maxDepth: options.maxDepth ?? MAX_JSON_DEPTH,
    maxNodes: options.maxNodes ?? MAX_JSON_NODES,
  };
  for (const [value, maximum] of [
    [limits.maxBytes, MAX_METADATA_BYTES],
    [limits.maxDepth, MAX_JSON_DEPTH],
    [limits.maxNodes, MAX_JSON_NODES],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
      throw new RangeError('JSON limits must be positive integers within protocol limits');
    }
  }
  return limits;
}

function jsonError(message = 'Invalid JSON metadata'): never {
  throw new ProtocolError('BAD_JSON', message);
}

function checkString(value: string): void {
  for (let index = 0; index < value.length; index++) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(++index);
      if (!(next >= 0xdc00 && next <= 0xdfff)) jsonError('Unpaired Unicode surrogate');
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      jsonError('Unpaired Unicode surrogate');
    }
  }
}

function checkNumber(value: number): void {
  if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) {
    jsonError('JSON numbers must be finite and integers must be safe');
  }
}

class Parser {
  private cursor = 0;
  private nodes = 0;

  constructor(private readonly source: string, private readonly limits: JsonLimits) {}

  parse(): JsonObject {
    const value = this.value(1);
    this.whitespace();
    if (this.cursor !== this.source.length) jsonError('Unexpected trailing JSON content');
    if (value === null || Array.isArray(value) || typeof value !== 'object') {
      jsonError('Metadata must be a JSON object');
    }
    return value;
  }

  private whitespace(): void {
    while (' \t\r\n'.includes(this.source[this.cursor] ?? '\0')) this.cursor++;
  }

  private value(depth: number): JsonValue {
    if (depth > this.limits.maxDepth || ++this.nodes > this.limits.maxNodes) {
      throw new ProtocolError('LIMIT_EXCEEDED', 'JSON structure exceeds its budget');
    }
    this.whitespace();
    const token = this.source[this.cursor];
    if (token === '{') return this.object(depth);
    if (token === '[') return this.array(depth);
    if (token === '"') return this.string();
    for (const [literal, result] of [['true', true], ['false', false], ['null', null]] as const) {
      if (this.source.startsWith(literal, this.cursor)) {
        this.cursor += literal.length;
        return result;
      }
    }
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.source.slice(this.cursor),
    )?.[0];
    if (number === undefined) jsonError();
    this.cursor += number.length;
    const result = Number(number);
    checkNumber(result);
    return result;
  }

  private string(): string {
    const start = this.cursor++;
    while (this.cursor < this.source.length) {
      const character = this.source[this.cursor++];
      if (character === '"') {
        // Only a single string token reaches JSON.parse; objects are built here.
        const value: unknown = JSON.parse(this.source.slice(start, this.cursor));
        if (typeof value !== 'string') jsonError();
        checkString(value);
        return value;
      }
      if (character === '\\') {
        const escaped = this.source[this.cursor++];
        if (escaped === 'u') {
          const hex = this.source.slice(this.cursor, this.cursor + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) jsonError();
          this.cursor += 4;
        } else if (escaped === undefined || !'"\\/bfnrt'.includes(escaped)) {
          jsonError();
        }
      } else if (character === undefined || character.charCodeAt(0) < 0x20) {
        jsonError();
      }
    }
    return jsonError('Unterminated JSON string');
  }

  private object(depth: number): JsonObject {
    this.cursor++;
    const result = Object.create(null) as JsonObject;
    this.whitespace();
    if (this.source[this.cursor] === '}') { this.cursor++; return result; }
    while (true) {
      this.whitespace();
      if (this.source[this.cursor] !== '"') jsonError();
      const key = this.string();
      if (Object.hasOwn(result, key)) jsonError('Duplicate JSON key');
      this.whitespace();
      if (this.source[this.cursor++] !== ':') jsonError();
      result[key] = this.value(depth + 1);
      this.whitespace();
      const delimiter = this.source[this.cursor++];
      if (delimiter === '}') return result;
      if (delimiter !== ',') jsonError();
    }
  }

  private array(depth: number): JsonValue[] {
    this.cursor++;
    const result: JsonValue[] = [];
    this.whitespace();
    if (this.source[this.cursor] === ']') { this.cursor++; return result; }
    while (true) {
      result.push(this.value(depth + 1));
      this.whitespace();
      const delimiter = this.source[this.cursor++];
      if (delimiter === ']') return result;
      if (delimiter !== ',') jsonError();
    }
  }
}

export function parseStrictJson(bytes: Uint8Array, options: Partial<JsonLimits> = {}): JsonObject {
  const limits = resolveJsonLimits(options);
  if (bytes.byteLength > limits.maxBytes) {
    throw new ProtocolError('LIMIT_EXCEEDED', 'JSON metadata exceeds its byte budget');
  }
  let source: string;
  try { source = utf8Decoder.decode(bytes); }
  catch { throw new ProtocolError('BAD_UTF8', 'Metadata is not valid UTF-8'); }
  if (source.startsWith('\ufeff')) jsonError('JSON byte order mark is not permitted');
  return new Parser(source, limits).parse();
}

/** Reject values JSON.stringify would silently drop or transform. */
export function encodeStrictJson(value: JsonObject, options: Partial<JsonLimits> = {}): Uint8Array {
  const limits = resolveJsonLimits(options);
  const fragments: string[] = [];
  const active = new Set<object>();
  let bytes = 0;
  let nodes = 0;
  function append(fragment: string): void {
    bytes += utf8Encoder.encode(fragment).byteLength;
    if (bytes > limits.maxBytes) {
      throw new ProtocolError('LIMIT_EXCEEDED', 'JSON metadata exceeds its byte budget');
    }
    fragments.push(fragment);
  }
  function string(input: string): void {
    if (input.length > limits.maxBytes) {
      throw new ProtocolError('LIMIT_EXCEEDED', 'JSON string exceeds its byte budget');
    }
    checkString(input);
    append(JSON.stringify(input));
  }
  function visit(input: unknown, depth: number): void {
    if (depth > limits.maxDepth || ++nodes > limits.maxNodes) {
      throw new ProtocolError('LIMIT_EXCEEDED', 'JSON structure exceeds its budget');
    }
    if (input === null) { append('null'); return; }
    if (typeof input === 'string') { string(input); return; }
    if (typeof input === 'boolean') { append(String(input)); return; }
    if (typeof input === 'number') { checkNumber(input); append(JSON.stringify(input)); return; }
    if (typeof input !== 'object') jsonError('Unsupported JSON value');
    if (active.has(input)) jsonError('Cyclic JSON value');
    active.add(input);
    if (Array.isArray(input)) {
      append('[');
      for (let index = 0; index < input.length; index++) {
        if (index > 0) append(',');
        const descriptor = Object.getOwnPropertyDescriptor(input, String(index));
        if (descriptor === undefined || !Object.hasOwn(descriptor, 'value')) jsonError();
        visit(descriptor.value, depth + 1);
      }
      append(']');
    } else {
      const prototype: unknown = Object.getPrototypeOf(input);
      if (prototype !== null && prototype !== Object.prototype) jsonError('Unsupported JSON object');
      if (Object.getOwnPropertySymbols(input).length > 0) jsonError('Unsupported JSON key');
      append('{');
      let first = true;
      for (const key of Object.keys(input)) {
        const descriptor = Object.getOwnPropertyDescriptor(input, key);
        if (descriptor === undefined || !Object.hasOwn(descriptor, 'value')) jsonError();
        if (!first) append(',');
        first = false;
        string(key);
        append(':');
        visit(descriptor.value, depth + 1);
      }
      append('}');
    }
    active.delete(input);
  }
  if (value === null || Array.isArray(value) || typeof value !== 'object') {
    jsonError('Metadata must be a JSON object');
  }
  visit(value, 1);
  return utf8Encoder.encode(fragments.join(''));
}
