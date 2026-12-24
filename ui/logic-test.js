// Pure frontend logic of ui/dist/index.html, without a browser or npm:
// the functions are extracted from the page and checked with node.
// Run from anywhere: `node ui/logic-test.js`.
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const html = fs.readFileSync(path.join(__dirname, "dist", "index.html"), "utf8");
const fns = ["collectionsPatch", "applyEdits", "collectionNameProblem", "collectionsProblem", "subscriptionHost", "sourcesProblem", "stableJson"]
  .map((n) => {
    const m = html.match(new RegExp("function " + n + "[\\s\\S]*?\\n}"));
    if (!m) throw new Error(n + " not found in index.html");
    return m[0];
  })
  .join("\n");
eval(fns);

// one plain collection stays the implicit key
assert.deepStrictEqual(collectionsPatch([{ name: "a" }]), { collection: "a" });
assert.deepStrictEqual(collectionsPatch([{ name: "a", tags: ["x"] }]), {
  collections: [{ name: "a", tags: ["x"] }],
});
assert.deepStrictEqual(collectionsPatch([]), {});

// deleting every row drops both keys: a hidden `collection` is not resurrected,
// and the input config is not mutated
const input = { collection: "old", collections: [{ name: "x" }], sources: [], listen: "x" };
const out = applyEdits(input, [{ name: "s", url: "u" }], []);
assert.deepStrictEqual(out, { sources: [{ name: "s", url: "u" }], listen: "x" });
assert.deepStrictEqual(input.collection, "old");
assert.deepStrictEqual(input.sources, []);
assert.deepStrictEqual(applyEdits({ sources: [] }, [], [{ name: "a" }]), {
  sources: [],
  collection: "a",
});

// names: the backend rules (src/config.rs::name_problem)
assert.equal(collectionNameProblem("registry"), "reserved name");
assert.equal(collectionNameProblem("Registry"), "reserved name");
assert.equal(collectionNameProblem(""), "name is empty");
for (const bad of [
  "a/b",
  "a\\b",
  "a..b",
  "a.",
  "a ",
  "a:b",
  "a?b",
  "a*b",
  "a|b",
  'a"b',
  "a<b",
  "a>b",
  "a\u0000b",
  "a\u007fb",
  "con",
  "con.json",
  // Win32 drops the trailing space of the stem
  "NUL .json",
  "con .x",
  "COM1",
  "conin$",
  "sources",
  // internal data-dir files (probe configs, manifest, hidden files)
  ".hidden",
  "cfg_1",
  "manifest",
  "main.2026-12-21T00-00-00Z",
  // the last dot counts, not the first one
  "a.b.2026-12-21T00-00-00Z",
]) {
  assert.ok(collectionNameProblem(bad), bad + " accepted");
}
// the backend accepts these (interior space, '#', non-ASCII, com0, a stamp
// without the dot of a history name): the GUI too
for (const good of [
  "all-open-whitelist",
  "vpn_1.eu",
  "Café VPN",
  "café #1",
  "com0",
  "2026-12-21T00-00-00Z",
  // only the exact internal names, not anything that merely starts alike
  "cfg",
  "manifesto",
]) {
  assert.equal(collectionNameProblem(good), null, good + " rejected");
}
// a C1 control (U+0085) is rejected like on the backend
assert.ok(collectionNameProblem("a\u0085b"));

// duplicates are case-insensitive: Foo.json and foo.json are one file
assert.equal(collectionsProblem([{ name: "main" }, { name: "vpn" }]), null);
assert.ok(collectionsProblem([{ name: "Foo" }, { name: "foo" }]));
assert.ok(collectionsProblem([{ name: "a..b" }]));

// config comparison ignores key order but not values
assert.equal(stableJson({ a: 1, b: [2, { c: 3, d: 4 }] }), stableJson({ b: [2, { d: 4, c: 3 }], a: 1 }));
assert.notEqual(stableJson({ a: 1 }), stableJson({ a: 2 }));
assert.notEqual(stableJson({ a: 1 }), stableJson({ a: "1" }));
assert.notEqual(stableJson([1, 2]), stableJson([2, 1]));
assert.equal(stableJson(null), "null");

// source names: duplicates and empty names are refused by the daemon
assert.equal(sourcesProblem([{ name: "a" }, { name: "b" }]), null);
assert.equal(sourcesProblem([{ name: "A" }, { name: "a" }]), null);
assert.ok(sourcesProblem([{ name: "a" }, { name: "a" }]));
assert.ok(sourcesProblem([{ name: "" }]));

// the subscription link: a wildcard listen address is not a destination
assert.equal(subscriptionHost("0.0.0.0:18081"), "127.0.0.1:18081");
assert.equal(subscriptionHost("[::]:18081"), "[::1]:18081");
assert.equal(subscriptionHost("127.0.0.1:18081"), "127.0.0.1:18081");
assert.equal(subscriptionHost("192.168.1.5:9000"), "192.168.1.5:9000");
assert.equal(subscriptionHost(""), "127.0.0.1:18081");
assert.equal(subscriptionHost(undefined), "127.0.0.1:18081");
console.log("frontend logic: patch/apply/name/duplicates/host ok");
