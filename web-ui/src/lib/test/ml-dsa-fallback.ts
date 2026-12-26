// The runtime's JavaScript ML-DSA verifier, which a test can block. pnpm keeps
// `@noble/post-quantum` out of this package's reach by name, so `vi.mock` needs
// the file the runtime itself resolves.
import { createRequire } from 'node:module'
import path from 'node:path'

const runtime = createRequire(path.resolve(process.cwd(), 'node_modules/@action-state-group/agent-action-capsule/package.json'))

export const ML_DSA_FALLBACK = runtime.resolve('@noble/post-quantum/ml-dsa.js')
