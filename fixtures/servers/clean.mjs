/**
 * Fixture: clean, read-only server.
 *
 * Expected audit result: minimal risk, every tool allowed by the generated
 * policy, no injection findings. Two tools per page so the collector's pagination
 * handling is exercised by a real server.
 */

import data from '../data/clean.json' with { type: 'json' };
import { serve } from './_server.mjs';

serve(data);
