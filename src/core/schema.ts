/**
 * Small, dependency-free helpers for reading JSON Schema documents the way an
 * MCP server actually publishes them. The auditor never validates data against
 * schemas; it needs to know which parameters exist, what they accept, and how
 * wide that acceptance is.
 */

export interface SchemaNode {
  /** JSON-pointer-ish location, e.g. `/inputSchema/properties/path`. */
  path: string;
  /** The last path segment (property name, `items`, `anyOf/0`...). */
  key: string;
  node: Record<string, unknown>;
}

const MAX_NODES = 4000;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Depth-first walk over every object node in a schema document. */
export function walkSchema(root: unknown, basePath = '/inputSchema'): SchemaNode[] {
  const out: SchemaNode[] = [];
  const stack: { node: unknown; path: string; key: string }[] = [
    { node: root, path: basePath, key: basePath.split('/').pop() ?? '' },
  ];
  while (stack.length > 0 && out.length < MAX_NODES) {
    const current = stack.pop()!;
    if (Array.isArray(current.node)) {
      current.node.forEach((child, i) => {
        stack.push({ node: child, path: `${current.path}/${i}`, key: String(i) });
      });
      continue;
    }
    if (!isPlainObject(current.node)) continue;
    out.push({ path: current.path, key: current.key, node: current.node });
    // `properties` maps names to schemas; keep the property name in the path.
    const properties = current.node.properties;
    if (isPlainObject(properties)) {
      for (const [name, child] of Object.entries(properties)) {
        stack.push({ node: child, path: `${current.path}/properties/${name}`, key: name });
      }
    }
    for (const [key, child] of Object.entries(current.node)) {
      if (key === 'properties') continue;
      if (Array.isArray(child) || isPlainObject(child)) {
        stack.push({ node: child, path: `${current.path}/${key}`, key });
      }
    }
  }
  return out;
}

/** Declared property names of the root object schema, in document order. */
export function rootProperties(schema: unknown): Record<string, unknown> {
  if (!isPlainObject(schema)) return {};
  const properties = schema.properties;
  return isPlainObject(properties) ? properties : {};
}

export function rootRequired(schema: unknown): string[] {
  if (!isPlainObject(schema)) return [];
  const required = schema.required;
  return Array.isArray(required) ? required.filter((v): v is string => typeof v === 'string') : [];
}

/** A property is a free string/number with no upper bound declared. */
export function isUnbounded(node: Record<string, unknown>): boolean {
  const type = node.type;
  if (type === 'string') {
    if (node.enum || node.const || node.maxLength || node.pattern || node.format) return false;
    return true;
  }
  if (type === 'integer' || type === 'number') {
    return node.maximum === undefined && node.exclusiveMaximum === undefined && !node.enum;
  }
  if (type === 'array') {
    return node.maxItems === undefined;
  }
  return false;
}

/**
 * True when the schema admits values outside its declared shape: an object with
 * `additionalProperties: true`, a bare `{}` inside a union, or a free `any`
 * type. These widen the effective tool surface even when no keyword matches.
 */
export function isOpenSchema(schema: unknown): boolean {
  if (!isPlainObject(schema)) return false;
  if (schema.additionalProperties === true) return true;
  if (schema.type === 'object' && schema.additionalProperties === undefined) {
    // JSON Schema objects are open by default; that is worth reporting.
    return Object.keys(rootProperties(schema)).length === 0;
  }
  return false;
}

/**
 * Every human-readable string in a schema (descriptions, titles, enums,
 * defaults, const values). Used for keyword and injection scanning.
 */
export function schemaStrings(
  root: unknown,
  basePath = '/inputSchema',
): { path: string; text: string }[] {
  const out: { path: string; text: string }[] = [];
  for (const { path, node } of walkSchema(root, basePath)) {
    for (const key of ['description', 'title', '$comment'] as const) {
      const value = node[key];
      if (typeof value === 'string' && value.trim() !== '') out.push({ path: `${path}/${key}`, text: value });
    }
    for (const key of ['enum', 'examples'] as const) {
      const value = node[key];
      if (Array.isArray(value)) {
        for (const item of value) {
          if (typeof item === 'string' && item.trim() !== '') out.push({ path: `${path}/${key}`, text: item });
        }
      }
    }
    if (typeof node.default === 'string' && node.default.trim() !== '') {
      out.push({ path: `${path}/default`, text: node.default });
    }
  }
  return out;
}

/** Compact one-line schema summary for tables. */
export function describeSchema(schema: unknown): string {
  const props = rootProperties(schema);
  const names = Object.keys(props);
  if (names.length === 0) return 'no parameters';
  const required = new Set(rootRequired(schema));
  return names.map((name) => (required.has(name) ? name : `${name}?`)).join(', ');
}

export interface ParamShape {
  name: string;
  path: string;
  types: string[];
  bounded: boolean;
  isArray: boolean;
}

export function paramShapes(schema: unknown): ParamShape[] {
  const props = rootProperties(schema);
  const shapes: ParamShape[] = [];
  for (const [name, raw] of Object.entries(props)) {
    const node = isPlainObject(raw) ? raw : {};
    const type = node.type;
    const types = Array.isArray(type)
      ? type.filter((v): v is string => typeof v === 'string')
      : typeof type === 'string'
        ? [type]
        : [];
    shapes.push({
      name,
      path: `/inputSchema/properties/${name}`,
      types,
      bounded: !isUnbounded(node),
      isArray: types.includes('array'),
    });
  }
  return shapes;
}
