// SPDX-License-Identifier: BUSL-1.1
/**
 * The site's brand assets are copies of the repo's `assets/brand/` files (the
 * one place to take the logo from). These tests pin the copies equal, so a
 * change to the logo is made there and copied here, never drifted apart.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { FAVICON_SVG, LOGO_SVG } from "../../src/site/brand";
import { ICON_180_PNG_B64, ICON_192_PNG_B64, ICON_512_PNG_B64 } from "../../src/site/icons";

const BRAND = fileURLToPath(new URL("../../../../assets/brand/", import.meta.url));
const read = (name: string): Buffer => readFileSync(BRAND + name);

describe("brand assets", () => {
  it("the favicon is assets/brand/mark-auto.svg and the header logo is assets/brand/logo-auto.svg", () => {
    expect(FAVICON_SVG).toBe(read("mark-auto.svg").toString("utf8").trim());
    expect(LOGO_SVG).toBe(read("logo-auto.svg").toString("utf8").trim());
  });

  it("the app icons are assets/brand/app-icon-<size>.png", () => {
    expect(ICON_180_PNG_B64).toBe(read("app-icon-180.png").toString("base64"));
    expect(ICON_192_PNG_B64).toBe(read("app-icon-192.png").toString("base64"));
    expect(ICON_512_PNG_B64).toBe(read("app-icon-512.png").toString("base64"));
  });

  it("the served SVGs are inert: no script, no event handler, no external reference", () => {
    for (const svg of [FAVICON_SVG, LOGO_SVG]) {
      expect(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"')).toBe(true);
      expect(svg).not.toMatch(/<script|<foreignObject|\son[a-z]+\s*=|href|url\(|@import/i);
      expect(svg.replace('xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/https?:/i);
    }
  });
});

describe("brand lockups", () => {
  it("are cropped to their artwork, so they line up with the text beside or below them", () => {
    for (const name of ["logo.svg", "logo-dark.svg", "logo-auto.svg"]) {
      expect(read(name).toString("utf8"), name).toContain('viewBox="36 44 980 240"');
    }
  });
});
