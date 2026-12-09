/**
 * Public API. The CLI and the web report both build on this entry point, so
 * anything exported here must stay free of Node built-ins.
 */

export * from './core/types.js';
export { splitIdentifier, normalize, escapeControl, clip } from './core/text.js';
export { buildReport, type BuildOptions } from './report/build.js';
export { assessTool, assessServer, gradeFor } from './risk/model.js';
export { classifyTool, RULES, buildContext, PARAM_GROUPS } from './classifier/rules.js';
export { scanText, scanTargets } from './classifier/injection.js';
export { generatePolicy, diffPolicy, renderPolicyDiffText, SECRET_DENY_GLOBS, WORKSPACE_VAR } from './policy/generate.js';
export { compareSurfaces, schemaWidenings, renderRegressionText } from './harness/compare.js';
export { parseDescriptor } from './collector/descriptor.js';
export { renderScanText, renderJson } from './report/render.js';
