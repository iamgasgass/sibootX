// Renders siboot X's art in iLoader X's tool-tile design (styles.mjs,
// glyph.mjs and tools.mjs are iLoader X's tools/icon, with siboot X's own
// tile added to tools.mjs):
//
//   node tools/icon/render.mjs build/icon
//   python3 tools/icon/build_assets.py build/icon
//
// Needs Playwright with Chromium (require('playwright')).

import { createRequire } from "node:module";
const { chromium } = createRequire(import.meta.url)("playwright");
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { toolTile } from "./styles.mjs";
import { TOOLS } from "./tools.mjs";

const out = process.argv[2] ?? "build/icon";
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1024, height: 1024 }, deviceScaleFactor: 1 });
for (const name of Object.keys(TOOLS)) for (const mode of ["light", "dark"]) {
  await page.setContent(`<!doctype html><html><body style="margin:0;background:transparent">${toolTile(name, mode)}</body></html>`);
  await page.screenshot({ path: join(out, `tool-${name}-${mode}.png`), omitBackground: true,
                          clip: { x: 0, y: 0, width: 1024, height: 1024 } });
}
await browser.close();
console.log("rendered to", out);
