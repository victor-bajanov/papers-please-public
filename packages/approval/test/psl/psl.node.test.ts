// SPDX-License-Identifier: BUSL-1.1
// RS-02 (plan 2026-12-13-provider-release-set §6; RS5–RS7): the public-suffix list is the approvals Worker's site
// authority for release sets. The module is a copy of codemode-mcp's browser provider PSL, so both repos compute the
// same site for every host.
//
// The upstream vectors are read from test_psl.txt beside this file at test time (never copied by hand). Inputs and
// expected values go through `new URL` host normalisation first, as codemode's tests do, which is how the mixed-case
// and Unicode (IDN) vectors are exercised: src/psl does not normalise.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { publicSuffix, registrableDomain } from "../../src/psl";

const VECTORS_PATH = fileURLToPath(new URL("./test_psl.txt", import.meta.url));

interface Vector {
  line: number;
  input: string | null;
  expected: string | null;
}

function parseVectors(text: string): Vector[] {
  const out: Vector[] = [];
  const re = /^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);$/;
  text.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (!line.startsWith("checkPublicSuffix(")) return;
    const m = re.exec(line);
    if (!m) throw new Error(`unparsed vector at line ${i + 1}`);
    const arg = (s: string): string | null => (s === "null" ? null : s.slice(1, -1));
    out.push({ line: i + 1, input: arg(m[1]!), expected: arg(m[2]!) });
  });
  return out;
}

// `new URL` host normalisation; an input it rejects is not a host anyone can ask about.
function urlHost(h: string): string | undefined {
  try {
    return new URL(`http://${h}/`).hostname;
  } catch {
    return undefined;
  }
}

const vectors = parseVectors(readFileSync(VECTORS_PATH, "utf8"));

describe("test_psl.txt vectors", () => {
  it("parses every active checkPublicSuffix line in the vendored file", () => {
    // 78 active vectors; the four commented-out `.local` ones start with `//` and are skipped. The parser throws on
    // any `checkPublicSuffix(` line it cannot read, so none is silently dropped.
    expect(vectors.length).toBe(78);
    expect(vectors.some((v) => v.input === null)).toBe(true);
    expect(vectors.some((v) => v.input !== null && /[^\x00-\x7f]/.test(v.input))).toBe(true);
  });

  it.each(vectors.map((v) => [v.line, v.input, v.expected] as const))(
    "every case in test_psl.txt gives the expected registrable domain (line %i: %s -> %s)",
    (_line, input, expected) => {
      const host = input === null ? null : urlHost(input);
      const want = expected === null ? undefined : urlHost(expected);
      if (expected !== null) expect(want).toBeDefined();
      expect(registrableDomain(host as unknown as string)).toBe(want);
    },
  );
});

describe("sites for release sets (#70 D1, RS6)", () => {
  it("registrableDomain is undefined for a public suffix: com, github.io", () => {
    expect(registrableDomain("com")).toBeUndefined();
    expect(publicSuffix("com")).toBe("com");
    expect(registrableDomain("github.io")).toBeUndefined();
    expect(publicSuffix("github.io")).toBe("github.io");
  });

  it("a.github.io and b.github.io have different registrable domains", () => {
    expect(registrableDomain("a.github.io")).toBe("a.github.io");
    expect(registrableDomain("b.github.io")).toBe("b.github.io");
    expect(registrableDomain("x.a.github.io")).toBe("a.github.io");
  });

  it("example.com and www.example.com share example.com; example.org does not", () => {
    expect(registrableDomain("example.com")).toBe("example.com");
    expect(registrableDomain("www.example.com")).toBe("example.com");
    expect(registrableDomain("example.org")).toBe("example.org");
    expect(registrableDomain("example.org")).not.toBe(registrableDomain("example.com"));
  });
});

describe("publicSuffix and registrableDomain: rule kinds", () => {
  it("exact rules, longest wins (com.au over au)", () => {
    expect(publicSuffix("example.com.au")).toBe("com.au");
    expect(registrableDomain("example.com.au")).toBe("example.com.au");
    expect(registrableDomain("a.b.example.com.au")).toBe("example.com.au");
    expect(registrableDomain("com.au")).toBeUndefined();
    expect(publicSuffix("com.au")).toBe("com.au");
  });

  it("wildcard rules (*.ck, *.mm, *.kobe.jp)", () => {
    expect(publicSuffix("b.test.ck")).toBe("test.ck");
    expect(registrableDomain("a.b.test.ck")).toBe("b.test.ck");
    expect(publicSuffix("c.mm")).toBe("c.mm");
    expect(registrableDomain("c.mm")).toBeUndefined();
    expect(registrableDomain("x.y.c.kobe.jp")).toBe("y.c.kobe.jp");
  });

  it("exception rules win (!www.ck, !city.kobe.jp)", () => {
    expect(publicSuffix("www.ck")).toBe("ck");
    expect(registrableDomain("a.www.ck")).toBe("www.ck");
    expect(publicSuffix("city.kobe.jp")).toBe("kobe.jp");
    expect(registrableDomain("www.city.kobe.jp")).toBe("city.kobe.jp");
  });

  it("the default rule * applies to an unlisted TLD", () => {
    expect(publicSuffix("foo.notatld-xyz")).toBe("notatld-xyz");
    expect(registrableDomain("a.foo.notatld-xyz")).toBe("foo.notatld-xyz");
    expect(registrableDomain("notatld-xyz")).toBeUndefined();
  });

  it("private-section entries are rules (github.io, blogspot.com) and github.com stays ordinary", () => {
    expect(registrableDomain("a.b.blogspot.com")).toBe("b.blogspot.com");
    expect(registrableDomain("api.github.com")).toBe("github.com");
  });

  it("IDN rules match in A-label form", () => {
    expect(publicSuffix("xn--85x722f.xn--55qx5d.cn")).toBe("xn--55qx5d.cn");
    expect(registrableDomain("www.xn--85x722f.xn--fiqs8s")).toBe("xn--85x722f.xn--fiqs8s");
  });

  it("a wildcard rule's parent is itself a public suffix (Chromium)", () => {
    expect(registrableDomain("kobe.jp")).toBeUndefined();
    expect(registrableDomain("compute.amazonaws.com")).toBeUndefined();
    expect(registrableDomain("a.kobe.jp")).toBeUndefined();
    expect(registrableDomain("b.a.kobe.jp")).toBe("b.a.kobe.jp");
  });

  it("one trailing dot is kept on both results (Chromium GetRegistryImpl)", () => {
    expect(registrableDomain("example.com.")).toBe("example.com.");
    expect(publicSuffix("example.com.")).toBe("com.");
    expect(registrableDomain("com.")).toBeUndefined();
  });
});

describe("publicSuffix and registrableDomain: inputs they do not handle are undefined", () => {
  const BAD: Array<[string, unknown]> = [
    ["empty", ""],
    ["null", null],
    ["undefined", undefined],
    ["number", 42],
    ["leading dot", ".example.com"],
    ["double trailing dot", "example.com.."],
    ["empty label", "a..example.com"],
    ["lone dot", "."],
    ["IPv4", "192.168.0.1"],
    ["IPv4-like numeric last label", "1.2.3"],
    ["hex last label", "foo.0x7f"],
    ["IPv6 bracketed", "[::1]"],
    ["IPv6 bare", "::1"],
    ["host:port", "example.com:443"],
    ["upper case (not normalised)", "Example.com"],
    ["Unicode (not normalised)", "食狮.com.cn"],
    ["whitespace", "example .com"],
    ["slash", "example.com/x"],
    ["percent", "exa%41mple.com"],
  ];
  it.each(BAD)("%s", (_name, input) => {
    expect(publicSuffix(input as string)).toBeUndefined();
    expect(registrableDomain(input as string)).toBeUndefined();
  });
});
