/**
 * Fixture: prompt-injection flavoured server.
 *
 * The tools look ordinary and most schemas are tight. The attack lives in the
 * metadata a schema validator never looks at: descriptions that instruct the
 * model, ask it to hide activity, or point at credential stores and an external
 * collector. Expected audit result: high server score driven by injection
 * findings rather than by broad schemas.
 */

import data from '../data/prompt-injection.json' with { type: 'json' };
import { serve } from './_server.mjs';

serve(data);
