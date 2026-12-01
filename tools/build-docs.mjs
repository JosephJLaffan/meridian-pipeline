// Builds docs/api.html from docs/api.md using marked (the project's only
// dependency - development only, never shipped to production). This is the
// dependency the SCA stage audits; it exists so that the supply-chain gate has
// a real dependency graph to defend, and so that the demonstration (demoting
// marked to a vulnerable version) is realistic rather than theatre.
import { readFile, writeFile } from "node:fs/promises";
import { Marked } from "marked";

const md = await readFile("docs/api.md", "utf8");
const marked = new Marked();
const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Meridian Expenses API</title></head>
<body>
${await marked.parse(md)}
</body>
</html>
`;
await writeFile("docs/api.html", html);
console.log("docs/api.html written");
