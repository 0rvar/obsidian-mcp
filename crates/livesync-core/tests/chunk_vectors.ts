// Regenerates CHUNK_ID_VECTORS in livesync_compat.rs by running
// livesync-commonlib's own HashManager (src/managers/HashManager) under bun.
//
//   bun crates/livesync-core/tests/chunk_vectors.ts <livesync-commonlib checkout>
//
// The checkout needs octagonal-wheels at the version its package.json pins
// in node_modules/octagonal-wheels (an unpacked npm tarball is enough: the
// hash code and its xxhash-wasm build ship inside that package). The block
// written into livesync_compat.rs names the commit and the version used.
// Run it from outside the checkout's directory, so bun reads no bunfig.toml
// from there.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const lib = process.argv[2];
if (!lib) {
    console.error("usage: bun chunk_vectors.ts <livesync-commonlib checkout>");
    process.exit(2);
}
const commit = Bun.spawnSync(["git", "-C", lib, "rev-parse", "HEAD"]).stdout.toString().trim();
if (!commit) throw new Error(`${lib} is not a git checkout`);
const owVersion = JSON.parse(readFileSync(join(lib, "node_modules/octagonal-wheels/package.json"), "utf8")).version;
const pinned = JSON.parse(readFileSync(join(lib, "package.json"), "utf8")).dependencies?.["octagonal-wheels"];
if (pinned && pinned !== owVersion) {
    throw new Error(`the checkout pins octagonal-wheels ${pinned}, node_modules has ${owVersion}`);
}

const { HashManager } = await import(join(lib, "src/managers/HashManager/HashManager.ts"));

async function chunkId(hashAlg: string, passphrase: string | null, piece: string): Promise<string> {
    const settings = { encrypt: passphrase !== null, passphrase: passphrase ?? "", hashAlg };
    const manager = new HashManager({ settingService: { currentSettings: () => settings } });
    await manager.initialise();
    return "h:" + (await manager.computeHash(piece));
}

const algorithms: [string, string][] = [
    ["xxhash64", "XXHash64"],
    ["xxhash32", "XXHash32"],
    ["", "Legacy"],
    ["sha1", "Sha1"],
    ["mixed-purejs", "MixedPureJs"],
];
const passphrases = ["correct horse", "pässwörd", "😀😀", null];
const pieces = ["hello\n", "é", "Ünïcødé text\r\n", "日本語のノート", "emoji 😀 here", "", "a"];

const rust = (s: string) => JSON.stringify(s).replace(/\\u000d/g, "\\r");
const rows: string[] = [];
for (const passphrase of passphrases) {
    for (const piece of pieces) {
        for (const [hashAlg, variant] of algorithms) {
            const id = await chunkId(hashAlg, passphrase, piece);
            rows.push(
                `        (${rust(piece)}, ${rust(passphrase ?? "")}, HashAlgorithm::${variant}, ${rust(id)}),`
            );
        }
    }
}

const begin = "    // BEGIN GENERATED CHUNK_ID_VECTORS";
const end = "    // END GENERATED CHUNK_ID_VECTORS";
const block = [
    begin,
    `    /// Chunk IDs as livesync-commonlib ${commit} computes them with`,
    `    /// octagonal-wheels ${owVersion}: its \`HashManager\` run under bun by`,
    "    /// `chunk_vectors.ts` next to this file. Regenerate with that script.",
    "    /// (content, passphrase or \"\", algorithm, expected chunk ID)",
    "    pub const CHUNK_ID_VECTORS: &[(&str, &str, HashAlgorithm, &str)] = &[",
    ...rows,
    "    ];",
    end,
].join("\n");

const target = join(dirname(new URL(import.meta.url).pathname), "livesync_compat.rs");
const source = readFileSync(target, "utf8");
const from = source.indexOf(begin);
const to = source.indexOf(end);
if (from < 0 || to < 0) throw new Error(`markers not found in ${target}`);
writeFileSync(target, source.slice(0, from) + block + source.slice(to + end.length));
console.log(`wrote ${rows.length} vectors (commonlib ${commit}, octagonal-wheels ${owVersion})`);
