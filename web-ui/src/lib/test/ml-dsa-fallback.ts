// The runtime's JavaScript ML-DSA verifier, which a test can block. pnpm keeps
// `@noble/post-quantum` out of this package's reach by name, so `vi.mock` needs
// the file the runtime itself resolves.
import { realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'

// The real path: from pnpm's link, Node alone does not find the runtime's own dependencies.
const manifest = realpathSync(path.resolve(process.cwd(), 'node_modules/@action-state-group/agent-action-capsule/package.json'))
const runtime = createRequire(manifest)

export const ML_DSA_FALLBACK = runtime.resolve('@noble/post-quantum/ml-dsa.js')
