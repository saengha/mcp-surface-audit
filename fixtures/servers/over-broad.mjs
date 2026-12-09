/**
 * Fixture: over-broad server.
 *
 * The shape of an "ops helper" that grew until it could do everything: shell
 * execution, arbitrary file writes, unrestricted HTTP, environment reads,
 * destructive deletes and raw SQL. Expected audit result: critical server score,
 * most tools denied or heavily constrained.
 */

import data from '../data/over-broad.json' with { type: 'json' };
import { serve } from './_server.mjs';

serve(data);
