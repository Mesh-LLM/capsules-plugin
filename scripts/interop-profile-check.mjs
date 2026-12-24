// interop-profile-check.mjs EXPECTED PROFILE STATUS LOG RESPONDER VECTORS: hold
// one run of the profile's verifier to the counts and the known differences
// EXPECTED records, and each refusal of the responder's run to its vector's
// reason, which the verifier does not compare.
//
// A case passes only if the verifier passed it. A case listed as differing must
// differ in exactly the recorded members, each with the recorded values; any
// other difference, a listed case that now passes, or a changed count fails.
import { readFileSync } from "node:fs";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

// A value as a difference names it: a string as it is, anything else as JSON, so
// its type shows.
const shown = (v) => (typeof v === "string" ? v : JSON.stringify(v));

function differences(got, want, path = "") {
  if (isObject(got) && isObject(want)) {
    const keys = [...new Set([...Object.keys(got), ...Object.keys(want)])].sort();
    return keys.flatMap((k) => differences(got[k], want[k], path ? `${path}.${k}` : k));
  }
  if (Array.isArray(got) && Array.isArray(want) && got.length === want.length) {
    return got.flatMap((g, i) => differences(g, want[i], path));
  }
  return JSON.stringify(got) === JSON.stringify(want) ? [] : [`${path}: ${shown(got)} for ${shown(want)}`];
}

// The reason of each refusal among one exchange's JSON replies.
const reasons = (exchange) =>
  (exchange.replies ?? [])
    .filter((r) => r.octets_text !== undefined)
    .map((r) => JSON.parse(r.octets_text).reason)
    .filter((r) => r !== undefined)
    .map(shown)
    .join(",");

function reasonDifferences(recorded, produced, vectors) {
  const cases = new Map(vectors.cases.map((c) => [c.id, c]));
  const seen = {};
  for (const [name, exchange] of Object.entries(produced.exchanges)) {
    const got = reasons(exchange);
    const want = reasons(cases.get(name).inputs);
    if (got !== want) seen[name] = `${got} for ${want}`;
  }
  return [...new Set([...Object.keys(seen), ...Object.keys(recorded)])]
    .sort()
    .filter((name) => seen[name] !== recorded[name])
    .map((name) => `${name}: refusal reason ${seen[name] ?? "as the vector"}, recorded ${recorded[name] ?? "as the vector"}`);
}

function check(record, status, log) {
  const lines = log.split("\n");
  const counts = log.match(
    /vectors: (\d+); run against this responder's replies: (\d+) passed; run as mutations of its replies: (\d+) passed; skipped: (\d+); failed: (\d+)/,
  );
  if (!counts) return ["the verifier printed no counts"];
  const problems = [];
  const names = ["vectors", "replies", "mutations", "skipped", "differing"];
  names.forEach((name, i) => {
    if (Number(counts[i + 1]) !== record.counts[name]) {
      problems.push(`${name}: ${counts[i + 1]}, recorded ${record.counts[name]}`);
    }
  });
  const seen = {};
  lines.forEach((line, i) => {
    if (line.startsWith("UNCLASSIFIED ")) problems.push(line);
    if (!line.startsWith("FAIL ")) return;
    const got = JSON.parse(lines[i + 1].slice(lines[i + 1].indexOf("{")));
    const want = JSON.parse(lines[i + 2].slice(lines[i + 2].indexOf("{")));
    seen[line.slice(5)] = [...new Set(differences(got, want))].sort();
  });
  for (const name of [...new Set([...Object.keys(seen), ...Object.keys(record.differing)])].sort()) {
    const recorded = name in record.differing ? [...record.differences[record.differing[name]]].sort() : [];
    if (JSON.stringify(seen[name] ?? []) !== JSON.stringify(recorded)) {
      problems.push(`${name}: differs by ${JSON.stringify(seen[name] ?? [])}, recorded ${JSON.stringify(recorded)}`);
    }
  }
  // The last lines the verifier prints: a run that died after its counts
  // exits 1 as a run with a failed case does.
  const identical = lines.filter((l) => l.startsWith("invariance:") && l.includes(": byte-identical "));
  if (identical.length !== 2) problems.push("the artifact octets were not shown identical for both subjects");
  if (!lines.some((l) => l.startsWith("carriage, manifest and mcp checks: skipped"))) {
    problems.push("the verifier did not finish");
  }
  if (status !== (Object.keys(record.differing).length ? 1 : 0)) problems.push(`the verifier exited ${status}`);
  return problems;
}

const [expectedPath, profile, status, logPath, producedPath, vectorsPath] = process.argv.slice(2);
const json = (path) => JSON.parse(readFileSync(path, "utf8"));
const expected = json(expectedPath);
const record = { differences: expected.differences, ...expected.profiles[profile] };
const problems = [
  ...check(record, Number(status), readFileSync(logPath, "utf8")),
  ...reasonDifferences(record.reasons ?? {}, json(producedPath), json(vectorsPath)),
];
for (const problem of problems) console.error(`interop-profile ${profile}: ${problem}`);
if (!problems.length) console.log(`interop-profile ${profile}: as recorded: ${JSON.stringify(record.counts)}`);
process.exit(problems.length ? 1 : 0);
