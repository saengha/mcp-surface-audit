/** Node-only helper: read a descriptor file from disk and parse it. */

import { readFile } from 'node:fs/promises';
import type { RawSurface } from '../core/types.js';
import { CollectorError } from './protocol.js';
import { parseDescriptor } from './descriptor.js';

export async function loadDescriptorFile(path: string): Promise<RawSurface & { diagnostics: string[] }> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    throw new CollectorError(`cannot read ${path}: ${(error as Error).message}`, 'parse');
  }
  return parseDescriptor(text, path);
}
