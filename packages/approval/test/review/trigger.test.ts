// SPDX-License-Identifier: BUSL-1.1
/**
 * S1: the device review trigger (script-review plan SR-D9, SR-D10, SR-D29,
 * SR-D33). One case per row of SR-D10 and per runner and wrapper word, the
 * assurance rule at each level, and the revision 1/2 rule.
 */
import { utf8 } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { deviceTrigger, RUNNER_WORDS, WRAPPER_WORDS, type DeviceTriggerInput, type TriggerFile } from "../../src/review/trigger";

const CWD = "/home/u/site";
const ASSURANCES = ["enclave-app-bound", "tpm", "software"] as const;

function file(role: TriggerFile["role"], path: string, kind: TriggerFile["kind"], hasContent = kind === "text", real = path, binding: TriggerFile["binding"] = "content"): TriggerFile {
  return { role, kind, hasContent, path: utf8(path), real: utf8(real), binding };
}

const GH: TriggerFile = file("program", "/usr/bin/gh", "binary", false);
const BASH: TriggerFile = file("program", "/usr/bin/bash", "binary", false);

function v3(program: string, argv: string[], files: TriggerFile[], o: Partial<DeviceTriggerInput> & { inline?: number[]; unresolved?: number } = {}): DeviceTriggerInput {
  return { program, argv, cwd: CWD, assurance: o.assurance ?? "enclave-app-bound", revision3: { files, inline: o.inline ?? [], unresolved: o.unresolved ?? 0 } };
}

function legacy(program: string, argv: string[], count: number | null, assurance = "enclave-app-bound"): DeviceTriggerInput {
  return { program, argv, cwd: CWD, assurance, legacyFileCount: count };
}

describe("SR-D10 rows at enclave-app-bound (kind trusted)", () => {
  it("a plain binary with no text file, no inline code, no runner or wrapper is out of scope", () => {
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "issue", "view", "1"], [GH]))).toEqual({ review: false, reasons: [], unverified: false, unverifiedFiles: [] });
  });

  it("`gh issue view 1 ';' rm -rf ~` does not trigger (no shell: the words are gh's arguments)", () => {
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "issue", "view", "1", ";", "rm", "-rf", "~"], [GH])).review).toBe(false);
  });

  it("(1) a text argument file triggers", () => {
    const r = deviceTrigger(v3("/usr/bin/bash", ["bash", "deploy.sh"], [BASH, file("argument", `${CWD}/deploy.sh`, "text")]));
    expect(r).toMatchObject({ review: true, reasons: ["text-file"], unverified: false });
  });

  it("(1) a text import triggers", () => {
    const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("import", `${CWD}/lib.sh`, "text")]));
    expect(r.reasons).toEqual(["text-file"]);
  });

  it("(2) a text program triggers (text-file and text-program)", () => {
    const r = deviceTrigger(v3(`${CWD}/run.sh`, ["./run.sh"], [file("program", `${CWD}/run.sh`, "text")]));
    expect(r.reasons).toEqual(["text-file", "text-program"]);
  });

  it("(3) inline interpreter code in argv triggers", () => {
    expect(deviceTrigger(v3("/usr/bin/bash", ["bash", "-c", "echo hi"], [BASH])).reasons).toEqual(["inline"]);
    expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "-c", "print(1)"], [file("program", "/usr/bin/python3", "binary", false)])).reasons).toEqual(["inline"]);
  });

  it("(3) review.inline non-empty triggers even when the local rule sees none", () => {
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH], { inline: [1] })).reasons).toEqual(["inline"]);
  });

  for (const w of ["npm", "pnpm", "yarn", "make", "gmake", "just", "task", "cargo", "npx", "bunx", "bun", "deno", "uvx"]) {
    it(`(4) runner ${w} triggers by program basename and by argv[0]`, () => {
      const prog = file("program", `/usr/local/bin/${w}`, "binary", false);
      expect(deviceTrigger(v3(`/usr/local/bin/${w}`, [w, "build"], [prog])).reasons, w).toContain("runner");
      // argv[0] alone (a multi-call binary), upper case, login dash
      expect(deviceTrigger(v3("/usr/bin/multi", [`/opt/bin/${w.toUpperCase()}`, "build"], [file("program", "/usr/bin/multi", "binary", false)])).reasons, w).toContain("runner");
    });
  }

  it("the runner and wrapper lists are SR-D10's, plus (review MINOR-3) go, uv, corepack and interpreters.ts's D25 wrappers", () => {
    expect([...RUNNER_WORDS]).toEqual(["npm", "pnpm", "yarn", "make", "gmake", "just", "task", "cargo", "npx", "bunx", "bun", "deno", "uvx", "go", "uv", "corepack"]);
    expect([...WRAPPER_WORDS]).toEqual([
      "xargs", "env", "genv", "timeout", "nohup", "watch", "nice", "find",
      "sudo", "doas", "time", "stdbuf", "ionice", "caffeinate", "script", "arch", "chrt", "taskset", "setsid", "unbuffer", "flock",
      "gtimeout", "gnice", "gnohup", "gstdbuf",
    ]);
  });

  it("review MINOR-3: a runner behind sudo, time or another D25 wrapper triggers; go run, uv run, corepack pnpm trigger", () => {
    const prog = (p: string) => [file("program", p, "binary", false)];
    for (const [program, argv] of [
      ["/usr/bin/sudo", ["sudo", "make", "deploy"]],
      ["/usr/bin/time", ["time", "make"]],
      ["/usr/bin/stdbuf", ["stdbuf", "-oL", "npm", "run", "x"]],
      ["/usr/bin/flock", ["flock", "/tmp/l", "make"]],
      ["/usr/local/bin/go", ["go", "run", "."]],
      ["/usr/local/bin/uv", ["uv", "run", "pytest"]],
      ["/usr/local/bin/corepack", ["corepack", "pnpm", "run", "x"]],
    ] as const) {
      expect(deviceTrigger(v3(program, [...argv], prog(program))).review, argv.join(" ")).toBe(true);
    }
    expect(deviceTrigger(v3("/usr/bin/sudo", ["sudo", "gh", "x"], prog("/usr/bin/sudo"))).reasons).not.toContain("wrapper");
  });

  for (const w of ["xargs", "env", "genv", "timeout", "nohup", "watch", "nice"]) {
    it(`(4) wrapper ${w}: triggers when a later word is an interpreter, a runner, a wrapper or a text file of the set; not for a plain binary`, () => {
      const prog = file("program", `/usr/bin/${w}`, "binary", false);
      const run = (argv: string[], files: TriggerFile[] = [prog]) => deviceTrigger(v3(`/usr/bin/${w}`, [w, ...argv], files));
      // (`watch` without -x runs a shell itself, which is (3)'s business, not the wrapper rule's)
      expect(run(["5", "gh", "issue", "list"]).reasons, `${w} gh`).not.toContain("wrapper");
      expect(run(["5", "/usr/bin/python3", "x.py"]).reasons, `${w} python`).toContain("wrapper");
      expect(run(["5", "make", "all"]).reasons, `${w} make`).toContain("wrapper");
      expect(run(["5", "nohup", "gh"]).reasons, `${w} nohup`).toContain("wrapper");
      // a later word naming a text file of the set (also (1))
      const t = run(["5", "./tool"], [prog, file("argument", `${CWD}/./tool`, "text")]).reasons;
      expect(t, `${w} text`).toContain("text-file");
      expect(t, `${w} text`).toContain("wrapper");
    });
  }

  it("(4) find is a wrapper only with -exec, -execdir, -ok or -okdir", () => {
    const prog = file("program", "/usr/bin/find", "binary", false);
    expect(deviceTrigger(v3("/usr/bin/find", ["find", ".", "-name", "bash"], [prog])).review).toBe(false);
    for (const o of ["-exec", "-execdir", "-ok", "-okdir"]) {
      expect(deviceTrigger(v3("/usr/bin/find", ["find", ".", o, "sh", "{}", ";"], [prog])).reasons, o).toContain("wrapper");
      expect(deviceTrigger(v3("/usr/bin/find", ["find", ".", o, "gh", "{}", ";"], [prog])).review, `${o} gh`).toBe(false);
    }
  });

  it("reasons are reported in a fixed order, each once", () => {
    const r = deviceTrigger(v3(`${CWD}/run.sh`, ["make", "-c", "x"], [file("program", `${CWD}/run.sh`, "text"), file("import", `${CWD}/a.sh`, "text")], { inline: [2] }));
    expect(r.reasons).toEqual(["text-file", "text-program", "inline", "runner"]);
  });
});

describe("SR-D9: trust in kind by assurance", () => {
  it("at enclave-app-bound a binary file and a text file without content are trusted", () => {
    const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("import", `${CWD}/big.sh`, "text", false)]));
    expect(r).toEqual({ review: true, reasons: ["text-file"], unverified: false, unverifiedFiles: [] });
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("argument", `${CWD}/x`, "binary", false)])).review).toBe(false);
  });

  for (const a of ["tpm", "software"]) {
    it(`at ${a}: every binary file and every text file without content is unverified; a text file with content is not`, () => {
      const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("argument", `${CWD}/x`, "text"), file("import", `${CWD}/big.sh`, "text", false)], { assurance: a }));
      expect(r).toEqual({ review: true, reasons: ["text-file", "unverified-file"], unverified: true, unverifiedFiles: [0, 2] });
    });
  }

  it("an unknown assurance is treated as below enclave-app-bound", () => {
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh"], [GH], { assurance: "bogus" })).unverifiedFiles).toEqual([0]);
  });
});

describe("SR-D29 / SR-D33: binary labels that never take code out of review", () => {
  for (const a of ASSURANCES) {
    it(`at ${a}: an interpreter's binary argument is unverified`, () => {
      for (const [program, argv0] of [
        ["/usr/bin/bash", "bash"],
        ["/usr/bin/python3.12", "python3.12"],
        ["/usr/local/bin/node", "node"],
        ["/usr/bin/perl", "perl"],
      ] as const) {
        const r = deviceTrigger(v3(program, [argv0, "payload"], [file("program", program, "binary", false), file("argument", `${CWD}/payload`, "binary", false)], { assurance: a }));
        expect(r.review, program).toBe(true);
        expect(r.unverified, program).toBe(true);
        expect(r.unverifiedFiles, program).toContain(1);
      }
    });

    it(`at ${a}: an interpreter reached through env (a later argv word) also makes a binary argument unverified`, () => {
      const r = deviceTrigger(v3("/usr/bin/env", ["env", "bash", "payload"], [file("program", "/usr/bin/env", "binary", false), file("argument", `${CWD}/payload`, "binary", false)], { assurance: a }));
      expect(r.unverifiedFiles).toContain(1);
    });

    it(`at ${a}: a binary import is unverified whatever the program`, () => {
      const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("import", `${CWD}/lib.py`, "binary", false)], { assurance: a }));
      expect(r.unverified).toBe(true);
      expect(r.unverifiedFiles).toContain(1);
      expect(r.reasons).toContain("unverified-file");
    });
  }

  it("at enclave-app-bound a non-interpreter's binary argument stays trusted", () => {
    const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "release", "upload", "dist.tar"], [GH, file("argument", `${CWD}/dist.tar`, "binary", false)]));
    expect(r.review).toBe(false);
  });
});

describe("review MINOR-2: the program record's real path counts", () => {
  for (const a of ASSURANCES) {
    it(`at ${a}: a renamed shell (./tool -> /usr/bin/bash) makes a binary argument unverified`, () => {
      const r = deviceTrigger(v3(`${CWD}/tool`, ["./tool", "payload"], [file("program", `${CWD}/tool`, "binary", false, "/usr/bin/bash"), file("argument", `${CWD}/payload`, "binary", false)], { assurance: a }));
      expect(r.unverifiedFiles).toContain(1);
      expect(r.unverified).toBe(true);
    });
  }

  it("a renamed runner (./b -> /usr/bin/make) is a runner; a renamed wrapper (./w -> /usr/bin/env) re-evaluates its words", () => {
    expect(deviceTrigger(v3(`${CWD}/b`, ["./b"], [file("program", `${CWD}/b`, "binary", false, "/usr/bin/make")])).reasons).toContain("runner");
    expect(deviceTrigger(v3(`${CWD}/w`, ["./w", "python3", "x.py"], [file("program", `${CWD}/w`, "binary", false, "/usr/bin/env")])).reasons).toContain("wrapper");
  });

  it("a real path that is not UTF-8 is read lossily, never a throw", () => {
    const f: TriggerFile = { role: "program", kind: "binary", hasContent: false, path: utf8("/usr/bin/gh"), real: new Uint8Array([0x2f, 0xff, 0xfe]), binding: "content" };
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh"], [f])).review).toBe(false);
  });
});

describe("SR-D44 (card S1b, from R2a's security review)", () => {
  it("MAJOR-3: a non-empty unresolved list triggers review (python3 -m mod, node ., python3 app/)", () => {
    const PY = file("program", "/usr/bin/python3", "binary", false);
    expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "app/"], [PY], { unresolved: 1 }))).toEqual({ review: true, reasons: ["unresolved"], unverified: false, unverifiedFiles: [] });
    expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "app/"], [PY])).review).toBe(false);
    // `-m` names code pp does not bind: unverified at every assurance by the option rule, unresolved list or not
    expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "-m", "mod"], [PY], { unresolved: 1 }))).toEqual({ review: true, reasons: ["interpreter-option", "unresolved"], unverified: true, unverifiedFiles: [] });
    expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "-m", "mod"], [PY]))).toEqual({ review: true, reasons: ["interpreter-option"], unverified: true, unverifiedFiles: [] });
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH], { unresolved: 64 })).reasons).toEqual(["unresolved"]);
  });

  for (const a of ASSURANCES) {
    it(`MAJOR-4 at ${a}: a binary argument under a text program (not an interpreter by name) is unverified`, () => {
      const r = deviceTrigger(v3(`${CWD}/run.sh`, ["./run.sh", "payload"], [file("program", `${CWD}/run.sh`, "text"), file("argument", `${CWD}/payload`, "binary", false)], { assurance: a }));
      expect(r.unverified).toBe(true);
      expect(r.unverifiedFiles).toEqual([1]);
      expect(r.reasons).toContain("unverified-file");
    });

    it(`MINOR-5 at ${a}: an argument or import bound unreadable or over is unverified, whatever its kind`, () => {
      for (const binding of ["unreadable", "over"] as const) {
        for (const role of ["argument", "import"] as const) {
          for (const kind of ["binary", "text"] as const) {
            const r = deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file(role, `${CWD}/x`, kind, false, `${CWD}/x`, binding)], { assurance: a }));
            expect(r.unverifiedFiles, `${binding} ${role} ${kind}`).toEqual(a === "enclave-app-bound" ? [1] : [0, 1]);
            expect(r.unverified).toBe(true);
          }
        }
      }
    });
  }

  it("at enclave-app-bound the program record bound over or unreadable stays trusted (the rule names arguments and imports)", () => {
    const r = deviceTrigger(v3("/usr/bin/gh", ["gh"], [file("program", "/usr/bin/gh", "binary", false, "/usr/bin/gh", "over")]));
    expect(r.review).toBe(false);
  });

  for (const a of ASSURANCES) {
    it(`S1b review MINOR-1 at ${a}: a text program record bound unreadable or over is unverified (it carries no hash and no content)`, () => {
      for (const binding of ["unreadable", "over"] as const) {
        const r = deviceTrigger(v3(`${CWD}/run.sh`, ["./run.sh"], [file("program", `${CWD}/run.sh`, "text", false, `${CWD}/run.sh`, binding)], { assurance: a }));
        expect(r, binding).toMatchObject({ review: true, unverified: true, unverifiedFiles: [0] });
        expect(r.reasons, binding).toContain("unverified-file");
      }
    });
  }

  it("S1b review MINOR-2: an inherited unresolved count or binding is a fault", () => {
    const FAULT = { review: true, reasons: ["fault"], unverified: true, unverifiedFiles: [] };
    const r3 = Object.create({ unresolved: 0 }) as Record<string, unknown>;
    r3.files = [GH];
    r3.inline = [];
    expect(deviceTrigger({ program: "/usr/bin/gh", argv: ["gh"], cwd: CWD, assurance: "enclave-app-bound", revision3: r3 as never })).toEqual(FAULT);
    const { binding: _b, ...rest } = GH;
    const inherited = Object.assign(Object.create({ binding: "content" }), rest) as TriggerFile;
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh"], [inherited]))).toEqual(FAULT);
  });

  it("a missing or bad binding or unresolved count is a fault", () => {
    const FAULT = { review: true, reasons: ["fault"], unverified: true, unverifiedFiles: [] };
    const { binding: _b, ...noBinding } = GH;
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh"], [noBinding as TriggerFile]))).toEqual(FAULT);
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh"], [{ ...GH, binding: "toString" as never }]))).toEqual(FAULT);
    for (const u of [-1, 1.5, "1", undefined, null]) {
      const input = v3("/usr/bin/gh", ["gh"], [GH]);
      (input.revision3 as { unresolved: unknown }).unresolved = u;
      expect(deviceTrigger(input), String(u)).toEqual(FAULT);
    }
  });
});

describe("SR-D45 (card S1c, from A2's security review MAJOR-1): a wrapper or runner over a text file counts as an interpreter run", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const shapes: [string, string, string[], TriggerFile[], number][] = [
    ["env ./job.sh ./blob.sh", "/usr/bin/env", ["env", "./job.sh", "./blob.sh"], [prog("/usr/bin/env"), file("argument", `${CWD}/./blob.sh`, "binary", false), file("argument", `${CWD}/./job.sh`, "text")], 1],
    ["timeout 5 ./job.sh ./blob.sh", "/usr/bin/timeout", ["timeout", "5", "./job.sh", "./blob.sh"], [prog("/usr/bin/timeout"), file("argument", `${CWD}/./blob.sh`, "binary", false), file("argument", `${CWD}/./job.sh`, "text")], 1],
    ["make -f Makefile run ./blob.sh", "/usr/bin/make", ["make", "-f", "Makefile", "run", "./blob.sh"], [prog("/usr/bin/make"), file("argument", `${CWD}/./blob.sh`, "binary", false), file("argument", `${CWD}/Makefile`, "text")], 1],
    // job.sh does `. "$1"`: the binary data file is loaded dynamically by the text script the wrapper runs
    ["env ./job.sh ./data", "/usr/bin/env", ["env", "./job.sh", "./data"], [prog("/usr/bin/env"), file("argument", `${CWD}/./data`, "binary", false), file("argument", `${CWD}/./job.sh`, "text")], 1],
  ];

  for (const [name, program, argv, files, idx] of shapes) {
    it(`${name}: the binary argument is unverified at enclave-app-bound`, () => {
      const r = deviceTrigger(v3(program, argv, files));
      expect(r.review, name).toBe(true);
      expect(r.unverified, name).toBe(true);
      expect(r.unverifiedFiles, name).toEqual([idx]);
      expect(r.reasons, name).toContain("unverified-file");
    });

    for (const a of ["tpm", "software"]) {
      it(`${name} at ${a}: unchanged (SR-D9 already marks every binary file)`, () => {
        expect(deviceTrigger(v3(program, argv, files, { assurance: a })).unverifiedFiles, name).toEqual([0, idx]);
      });
    }
  }

  it("a wrapper over a plain binary, or a non-runner with a binary argument, stays trusted at enclave-app-bound", () => {
    expect(deviceTrigger(v3("/usr/bin/timeout", ["timeout", "5", "gh", "x"], [prog("/usr/bin/timeout"), file("argument", `${CWD}/x`, "binary", false)])).unverified).toBe(false);
    expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "release", "upload", "dist.tar"], [GH, file("argument", `${CWD}/dist.tar`, "binary", false)])).review).toBe(false);
  });
});

describe("C1 security review, item 3: records omitted entirely rest on the assurance level", () => {
  // `bash deploy.sh` sent with only the program record (the argument record left out): the server
  // cannot know an argv word is a file, so nothing marks the omission itself.
  const omitted = (a: string) => deviceTrigger(v3("/usr/bin/bash", ["bash", "deploy.sh"], [BASH], { assurance: a }));

  it("at enclave-app-bound (only the signed pp can sign) the omission is trusted: out of scope", () => {
    expect(omitted("enclave-app-bound")).toEqual({ review: false, reasons: [], unverified: false, unverifiedFiles: [] });
  });

  for (const a of ["tpm", "software"]) {
    it(`at ${a} the binary program is unverified, so the request is reviewed and the result is unverified`, () => {
      expect(omitted(a)).toEqual({ review: true, reasons: ["unverified-file"], unverified: true, unverifiedFiles: [0] });
    });
  }
});

describe("revision 1/2 bodies", () => {
  it("a 2-file script fact triggers (later reviewMissing under the gate)", () => {
    expect(deviceTrigger(legacy("/usr/bin/bash", ["bash", "deploy.sh"], 2))).toEqual({ review: true, reasons: ["script-files"], unverified: false, unverifiedFiles: [] });
  });

  it("SR-D42: a 1-file fact triggers too (any collected script entry); no script entry triggers only by (3) or (4) at enclave-app-bound", () => {
    expect(deviceTrigger(legacy("/usr/bin/gh", ["gh", "x"], 1))).toEqual({ review: true, reasons: ["script-files"], unverified: false, unverifiedFiles: [] });
    // the downgrade of the security review: an old pp running a script directly
    expect(deviceTrigger(legacy("/home/u/site/deploy.sh", ["./deploy.sh"], 1)).review).toBe(true);
    expect(deviceTrigger(legacy("/usr/bin/gh", ["gh", "x"], null)).review).toBe(false);
    expect(deviceTrigger(legacy("/usr/bin/bash", ["bash", "-c", "x"], null)).reasons).toEqual(["inline"]);
    expect(deviceTrigger(legacy("/usr/bin/npm", ["npm", "run", "x"], null)).reasons).toEqual(["runner"]);
    expect(deviceTrigger(legacy("/usr/bin/env", ["env", "python3", "x.py"], null)).reasons).toEqual(["wrapper"]);
  });

  for (const a of ["tpm", "software", "bogus"]) {
    it(`SR-D42: below enclave-app-bound (${a}) a revision 1/2 body triggers regardless`, () => {
      expect(deviceTrigger(legacy("/usr/bin/gh", ["gh"], null, a))).toEqual({ review: true, reasons: ["legacy-assurance"], unverified: false, unverifiedFiles: [] });
      expect(deviceTrigger(legacy("/usr/bin/gh", ["gh"], 1, a)).reasons).toEqual(["script-files", "legacy-assurance"]);
    });
  }
});

describe("fail closed", () => {
  it("malformed input never throws: reviewed and unverified", () => {
    for (const bad of [null, {}, { program: 1, argv: [] }, { program: "/x", argv: "x", cwd: "/" }, { program: "/x", argv: ["x"], cwd: "/", assurance: "tpm", revision3: { files: null, inline: [] } }]) {
      const r = deviceTrigger(bad as unknown as DeviceTriggerInput);
      expect(r).toEqual({ review: true, reasons: ["fault"], unverified: true, unverifiedFiles: [] });
    }
  });

  it("SR-D42 / review MINOR-1: neither body form, both, an own undefined revision3, or a bad count is a fault", () => {
    const base = { program: "/usr/bin/gh", argv: ["gh"], cwd: CWD, assurance: "enclave-app-bound" };
    const FAULT = { review: true, reasons: ["fault"], unverified: true, unverifiedFiles: [] };
    for (const bad of [
      base,
      { ...base, revision3: undefined },
      { ...base, legacyFileCount: undefined },
      { ...base, revision3: { files: [GH], inline: [] }, legacyFileCount: 1 },
      { ...base, revision3: { files: [GH], inline: [] }, legacyFileCount: null },
      { ...base, legacyFileCount: 0 },
      { ...base, legacyFileCount: 1.5 },
      { ...base, legacyFileCount: "2" },
    ]) {
      expect(deviceTrigger(bad as unknown as DeviceTriggerInput), JSON.stringify(Object.keys(bad))).toEqual(FAULT);
    }
  });
});

describe("an interpreter program from a system directory below enclave-app-bound (a binary label the interpreter never hides code behind)", () => {
  const prog = (p: string, real = p, binding: TriggerFile["binding"] = "content") => file("program", p, "binary", false, real, binding);
  const script = (name: string) => file("argument", name.startsWith("/") ? name : `${CWD}/${name}`, "text");
  const REVIEWABLE = { review: true, reasons: ["text-file"], unverified: false, unverifiedFiles: [] };

  for (const a of ["tpm", "software"]) {
    it(`at ${a}: \`/bin/bash x.sh\` and \`/usr/bin/python3 x.py\` with the script sent as text are reviewable`, () => {
      expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), script("x.sh")], { assurance: a }))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "x.py"], [prog("/usr/bin/python3"), script("x.py"), file("import", `${CWD}/lib.py`, "text")], { assurance: a }))).toEqual(REVIEWABLE);
    });

    it(`at ${a}: every system directory, shell flags before the script, an absolute script, a versioned or linked interpreter, and an over-budget program record`, () => {
      for (const dir of ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/usr/sbin", "/sbin"]) {
        expect(deviceTrigger(v3(`${dir}/bash`, ["bash", "x.sh"], [prog(`${dir}/bash`), script("x.sh")], { assurance: a })), dir).toEqual(REVIEWABLE);
      }
      expect(deviceTrigger(v3("/bin/bash", ["bash", "-eu", "x.sh", "prod"], [prog("/bin/bash"), script("x.sh")], { assurance: a }))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/bin/perl", ["perl", "/srv/job/x.pl"], [prog("/usr/bin/perl"), script("/srv/job/x.pl")], { assurance: a }))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/bin/python3.12", ["python3.12", "x.py"], [prog("/usr/bin/python3.12"), script("x.py")], { assurance: a }))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/bin/sh", ["sh", "x.sh"], [prog("/bin/sh", "/usr/bin/dash"), script("x.sh")], { assurance: a }))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/local/bin/node", ["node", "x.js"], [prog("/usr/local/bin/node", "/usr/local/bin/node", "over"), script("x.js")], { assurance: a }))).toEqual(REVIEWABLE);
    });

    const stillUnverified = (what: string, input: DeviceTriggerInput, expected: number[]) => {
      const r = deviceTrigger(input);
      expect(r.unverified, what).toBe(true);
      expect(r.unverifiedFiles, what).toEqual(expected);
      expect(r.reasons, what).toContain("unverified-file");
    };

    it(`at ${a}: a program not from a system directory, or under the working directory, stays unverified`, () => {
      const o = { assurance: a };
      stillUnverified("./bash x.sh", v3(`${CWD}/bash`, ["./bash", "x.sh"], [prog(`${CWD}/bash`), script("x.sh")], o), [0]);
      stillUnverified("relative program", v3("bash", ["bash", "x.sh"], [prog("bash"), script("x.sh")], o), [0]);
      stillUnverified("/home/u/bin/bash", v3("/home/u/bin/bash", ["bash", "x.sh"], [prog("/home/u/bin/bash"), script("x.sh")], o), [0]);
      stillUnverified("/tmp/bash", v3("/tmp/bash", ["bash", "x.sh"], [prog("/tmp/bash"), script("x.sh")], o), [0]);
      for (const p of ["/usr/bin/../../tmp/bash", "/usr/bin/./bash", "/usr//bin/bash", "/usr/bin/sub/bash", "/usr/bin/", "/usr/bin/.."]) {
        stillUnverified(p, v3(p, ["bash", "x.sh"], [prog(p), script("x.sh")], o), [0]);
      }
      // the working directory is a system directory, or above one
      for (const cwd of ["/usr/bin", "/usr", "/", "/usr/bin/"]) {
        stillUnverified(`cwd ${cwd}`, { ...v3("/usr/bin/bash", ["bash", "/srv/x.sh"], [prog("/usr/bin/bash"), script("/srv/x.sh")], o), cwd }, [0]);
      }
      // the real path is code the agent wrote, or not an interpreter
      stillUnverified("real under cwd", v3("/usr/local/bin/bash", ["bash", "x.sh"], [prog("/usr/local/bin/bash", `${CWD}/evil`), script("x.sh")], o), [0]);
      stillUnverified("real not an interpreter", v3("/usr/bin/python3", ["python3", "x.py"], [prog("/usr/bin/python3", "/usr/bin/curl"), script("x.py")], o), [0]);
      stillUnverified("real relative", v3("/usr/bin/python3", ["python3", "x.py"], [prog("/usr/bin/python3", "python3"), script("x.py")], o), [0]);
      // the record's own path is judged without a real path too, and a real path is judged as written
      const noReal = (x: string): TriggerFile => ({ ...prog(x), real: new Uint8Array() });
      for (const x of [`${CWD}/bash`, "/tmp/bash", "/usr/bin/curl"]) stillUnverified(`${x}, no real path`, v3(x, ["bash", "x.sh"], [noReal(x), script("x.sh")], o), [0]);
      stillUnverified("real through ..", v3("/usr/local/bin/bash", ["bash", "x.sh"], [prog("/usr/local/bin/bash", "/usr/../home/u/site/bash"), script("x.sh")], o), [0]);
      // the record is not the binding's program, or there are two program records, or it is text without its content
      stillUnverified("record not the program", v3(`${CWD}/bash`, ["bash", "x.sh"], [prog("/bin/bash"), script("x.sh")], o), [0]);
      stillUnverified("two program records", v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), prog("/usr/bin/bash"), script("x.sh")], o), [0, 1]);
      stillUnverified("a text program without content", v3("/bin/bash", ["bash", "x.sh"], [file("program", "/bin/bash", "text", false), script("x.sh")], o), [0]);
      const nonUtf8: TriggerFile = { ...prog("/usr/bin/bash"), path: new Uint8Array([...utf8("/usr/bin/bash"), 0xff]) };
      stillUnverified("program path not UTF-8", v3("/usr/bin/bash", ["bash", "x.sh"], [nonUtf8, script("x.sh")], o), [0]);
    });

    it(`at ${a}: a program that is not an interpreter family (curl, env, sudo, a runner's wrapper) stays unverified`, () => {
      const o = { assurance: a };
      stillUnverified("/usr/bin/curl", v3("/usr/bin/curl", ["curl", "x.sh"], [prog("/usr/bin/curl"), script("x.sh")], o), [0]);
      stillUnverified("/usr/bin/env bash x.sh", v3("/usr/bin/env", ["env", "bash", "x.sh"], [prog("/usr/bin/env"), script("x.sh")], o), [0]);
      stillUnverified("/usr/bin/sudo bash x.sh", v3("/usr/bin/sudo", ["sudo", "bash", "x.sh"], [prog("/usr/bin/sudo"), script("x.sh")], o), [0]);
      stillUnverified("/usr/bin/timeout 5 /bin/bash x.sh", v3("/usr/bin/timeout", ["timeout", "5", "/bin/bash", "x.sh"], [prog("/usr/bin/timeout"), script("x.sh")], o), [0]);
    });

    it(`at ${a}: the script operand binary, withheld, unbound or not sent at all, or any other binary record, keeps the program unverified`, () => {
      const o = { assurance: a };
      const B = prog("/bin/bash");
      stillUnverified("operand binary (SR-D29 too)", v3("/bin/bash", ["bash", "x.sh"], [B, file("argument", `${CWD}/x.sh`, "binary", false)], o), [0, 1]);
      stillUnverified("operand text without content", v3("/bin/bash", ["bash", "x.sh"], [B, file("argument", `${CWD}/x.sh`, "text", false)], o), [0, 1]);
      stillUnverified("operand unbound", v3("/bin/bash", ["bash", "x.sh"], [B, file("argument", `${CWD}/x.sh`, "text", false, `${CWD}/x.sh`, "over")], o), [0, 1]);
      stillUnverified("operand record left out", v3("/bin/bash", ["bash", "x.sh"], [B], o), [0]);
      stillUnverified("operand record for another word", v3("/bin/bash", ["bash", "x.sh", "y.sh"], [B, script("y.sh")], o), [0]);
      stillUnverified("no operand (stdin)", v3("/bin/bash", ["bash"], [B], o), [0]);
      stillUnverified("inline code beside the script", v3("/bin/bash", ["bash", "x.sh"], [B, script("x.sh")], { ...o, inline: [1] }), [0]);
      stillUnverified("python3 -c code x.py", v3("/usr/bin/python3", ["python3", "-cimport os", "x.py"], [prog("/usr/bin/python3"), script("x.py")], o), [0]);
      stillUnverified("python3 - x.py (stdin)", v3("/usr/bin/python3", ["python3", "-", "x.py"], [prog("/usr/bin/python3"), script("x.py")], o), [0]);
      stillUnverified("bash -- -evil x.sh (the operand after -- has no record)", v3("/bin/bash", ["bash", "--", "-evil", "x.sh"], [B, script("x.sh")], o), [0]);
      stillUnverified("an option value taken for the operand", v3("/bin/bash", ["bash", "-o", "pipefail", "x.sh"], [B, script("x.sh")], o), [0]);
      stillUnverified("a binary import", v3("/bin/bash", ["bash", "x.sh"], [B, script("x.sh"), file("import", `${CWD}/lib.sh`, "binary", false)], o), [0, 2]);
      stillUnverified("an import withheld", v3("/bin/bash", ["bash", "x.sh"], [B, script("x.sh"), file("import", `${CWD}/lib.sh`, "text", false)], o), [0, 2]);
      stillUnverified("a second, binary argument (SR-D29)", v3("/bin/bash", ["bash", "x.sh", "payload"], [B, file("argument", `${CWD}/payload`, "binary", false), script("x.sh")], o), [0, 1]);
    });

    it(`at ${a}: the SR-D45 wrapper and runner shapes are unchanged`, () => {
      const p = (x: string) => file("program", x, "binary", false);
      stillUnverified("env ./job.sh ./blob.sh", v3("/usr/bin/env", ["env", "./job.sh", "./blob.sh"], [p("/usr/bin/env"), file("argument", `${CWD}/./blob.sh`, "binary", false), file("argument", `${CWD}/./job.sh`, "text")], { assurance: a }), [0, 1]);
      stillUnverified("make -f Makefile run ./blob.sh", v3("/usr/bin/make", ["make", "-f", "Makefile", "run", "./blob.sh"], [p("/usr/bin/make"), file("argument", `${CWD}/./blob.sh`, "binary", false), file("argument", `${CWD}/Makefile`, "text")], { assurance: a }), [0, 1]);
    });
  }

  it("at enclave-app-bound the verdicts are unchanged", () => {
    expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), script("x.sh")]))).toEqual(REVIEWABLE);
    expect(deviceTrigger(v3(`${CWD}/bash`, ["./bash", "x.sh"], [prog(`${CWD}/bash`), script("x.sh")]))).toEqual(REVIEWABLE);
    expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), file("argument", `${CWD}/x.sh`, "binary", false)])).unverifiedFiles).toEqual([1]);
    expect(deviceTrigger(v3("/usr/bin/bash", ["bash", "deploy.sh"], [BASH]))).toEqual({ review: false, reasons: [], unverified: false, unverifiedFiles: [] });
  });
});

describe("the system-interpreter exemption is narrow: closed families, no loading options, a system real path (post-review round 2)", () => {
  const prog = (p: string, real = p) => file("program", p, "binary", false, real);
  const text = (name: string) => file("argument", name.startsWith("/") ? name : `${CWD}/${name}`, "text");
  const REVIEWABLE = { review: true, reasons: ["text-file"], unverified: false, unverifiedFiles: [] };
  /** The program record is the one marked unverified (the exemption did not apply). */
  const notExempt = (what: string, input: DeviceTriggerInput) => {
    const r = deviceTrigger(input);
    expect(r.unverified, what).toBe(true);
    expect(r.unverifiedFiles, what).toContain(0);
  };

  for (const a of ["tpm", "software"]) {
    const o = { assurance: a };

    it(`at ${a}: the honest shapes stay reviewable (every closed family, -e/-u/-x clusters for shells, a system real path)`, () => {
      for (const [p, w, s] of [
        ["/bin/sh", "sh", "x.sh"], ["/bin/bash", "bash", "x.sh"], ["/bin/dash", "dash", "x.sh"], ["/bin/zsh", "zsh", "x.sh"], ["/bin/ksh", "ksh", "x.sh"],
        ["/usr/bin/python", "python", "x.py"], ["/usr/bin/python3", "python3", "x.py"], ["/usr/bin/python3.12", "python3.12", "x.py"],
        ["/usr/local/bin/node", "node", "x.js"], ["/usr/bin/perl", "perl", "x.pl"], ["/usr/bin/ruby", "ruby", "x.rb"],
      ] as const) {
        expect(deviceTrigger(v3(p, [w, s], [prog(p), text(s)], o)), p).toEqual(REVIEWABLE);
      }
      for (const flags of ["-e", "-u", "-x", "-eu", "-eux", "-xe"]) {
        expect(deviceTrigger(v3("/bin/bash", ["bash", flags, "x.sh"], [prog("/bin/bash"), text("x.sh")], o)), flags).toEqual(REVIEWABLE);
      }
      expect(deviceTrigger(v3("/bin/sh", ["sh", "-e", "-u", "x.sh"], [prog("/bin/sh", "/usr/bin/dash"), text("x.sh")], o))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "x.py"], [prog("/usr/bin/python3", "/usr/bin/python3.11"), text("x.py")], o))).toEqual(REVIEWABLE);
      // an absent or empty real path: the program path alone decides
      expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [{ ...prog("/bin/bash"), real: new Uint8Array() }, text("x.sh")], o))).toEqual(REVIEWABLE);
      const { real: _r, ...noReal } = prog("/bin/bash");
      expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [noReal as TriggerFile, text("x.sh")], o))).toEqual(REVIEWABLE);
    });

    it(`at ${a}: review MAJOR-1: an option word before the script (loading code, or taking a decoy file as its value) is not exempt`, () => {
      const cases: Array<[string, string, string[], string[]]> = [
        ["node --title benign.js evildir", "/usr/bin/node", ["node", "--title", "benign.js", "evildir"], ["benign.js"]],
        ["perl -I benign.pl -S evilscript", "/usr/bin/perl", ["perl", "-I", "benign.pl", "-S", "evilscript"], ["benign.pl"]],
        ["ruby -r./evil x.rb", "/usr/bin/ruby", ["ruby", "-r./evil", "x.rb"], ["x.rb"]],
        ["ruby -I. -revil x.rb", "/usr/bin/ruby", ["ruby", "-I.", "-revil", "x.rb"], ["x.rb"]],
        ["perl -I. -MEvil x.pl", "/usr/bin/perl", ["perl", "-I.", "-MEvil", "x.pl"], ["x.pl"]],
        ["bash -l x.sh", "/usr/bin/bash", ["bash", "-l", "x.sh"], ["x.sh"]],
        ["bash --login x.sh", "/usr/bin/bash", ["bash", "--login", "x.sh"], ["x.sh"]],
        ["bash -i x.sh", "/usr/bin/bash", ["bash", "-i", "x.sh"], ["x.sh"]],
        ["bash -el x.sh", "/usr/bin/bash", ["bash", "-el", "x.sh"], ["x.sh"]],
        ["bash -eo pipefail x.sh", "/usr/bin/bash", ["bash", "-eo", "pipefail", "x.sh"], ["x.sh", "pipefail"]],
        ["bash -o pipefail x.sh", "/usr/bin/bash", ["bash", "-o", "pipefail", "x.sh"], ["x.sh", "pipefail"]],
        ["bash -r x.sh", "/usr/bin/bash", ["bash", "-r", "x.sh"], ["x.sh"]],
        ["bash -v x.sh", "/usr/bin/bash", ["bash", "-v", "x.sh"], ["x.sh"]],
        ["bash -- x.sh", "/usr/bin/bash", ["bash", "--", "x.sh"], ["x.sh"]],
        ["python3 -m evil x.py", "/usr/bin/python3", ["python3", "-m", "evil", "x.py"], ["x.py"]],
        ["python3 -W ignore x.py", "/usr/bin/python3", ["python3", "-W", "ignore", "x.py"], ["x.py", "ignore"]],
        ["python3 -u x.py", "/usr/bin/python3", ["python3", "-u", "x.py"], ["x.py"]],
        ["python3 -e x.py (a shell flag on a non-shell)", "/usr/bin/python3", ["python3", "-e", "x.py"], ["x.py"]],
        ["node --require ./evil x.js", "/usr/bin/node", ["node", "--require", "./evil", "x.js"], ["x.js"]],
        ["node -r ./evil x.js", "/usr/bin/node", ["node", "-r", "./evil", "x.js"], ["x.js"]],
        ["node --import ./evil.mjs x.js", "/usr/bin/node", ["node", "--import", "./evil.mjs", "x.js"], ["x.js"]],
        ["node --loader ./evil.mjs x.js", "/usr/bin/node", ["node", "--loader", "./evil.mjs", "x.js"], ["x.js"]],
        ["node --require=./evil x.js", "/usr/bin/node", ["node", "--require=./evil", "x.js"], ["x.js"]],
        ["-bash x.sh (argv[0] with the login mark)", "/usr/bin/bash", ["-bash", "x.sh"], ["x.sh"]],
        ["-python3 x.py (argv[0] starting with -)", "/usr/bin/python3", ["-python3", "x.py"], ["x.py"]],
      ];
      // an option word that is also a recorded file name is still an option
      cases.push(["bash -l x.sh with a decoy file named -l", "/usr/bin/bash", ["bash", "-l", "x.sh"], ["-l", "x.sh"]]);
      cases.push(["python3 -i x.py with a decoy file named -i", "/usr/bin/python3", ["python3", "-i", "x.py"], ["-i", "x.py"]]);
      for (const [what, p, argv, names] of cases) notExempt(what, v3(p, argv, [prog(p), ...names.map(text)], o));
    });

    it(`at ${a}: review MAJOR-2: subcommand interpreters and runners with a decoy file named like the subcommand are not exempt`, () => {
      notExempt("deno task build", v3("/usr/local/bin/deno", ["deno", "task", "build"], [prog("/usr/local/bin/deno"), text("task")], o));
      notExempt("deno run x.ts", v3("/usr/local/bin/deno", ["deno", "run", "x.ts"], [prog("/usr/local/bin/deno"), text("x.ts")], o));
      notExempt("swift run", v3("/usr/bin/swift", ["swift", "run"], [prog("/usr/bin/swift"), text("run")], o));
      notExempt("bun build", v3("/usr/local/bin/bun", ["bun", "build"], [prog("/usr/local/bin/bun"), text("build")], o));
      notExempt("bun x.ts", v3("/usr/local/bin/bun", ["bun", "x.ts"], [prog("/usr/local/bin/bun"), text("x.ts")], o));
    });

    it(`at ${a}: review MINOR-3: families outside the closed list, and loose spellings, are not exempt`, () => {
      notExempt("lua -l evil benign.lua", v3("/usr/bin/lua", ["lua", "-l", "evil", "benign.lua"], [prog("/usr/bin/lua"), text("evil"), text("benign.lua")], o));
      notExempt("php -dextension x.php", v3("/usr/bin/php", ["php", "-dextension=/tmp/e.so", "x.php"], [prog("/usr/bin/php"), text("x.php")], o));
      for (const n of ["lua", "luajit", "php", "fish", "csh", "tcsh", "tclsh", "expect", "osascript", "Rscript", "R", "pwsh", "powershell", "swift", "deno", "bun", "nodejs", "pypy3", "mksh", "rbash", "ash", "tsx", "ts-node", "luajit-evil", "bash-preview", "node-universal", "sh2", "bash5", "python3.12-intel64", "pythonw", "python3.13t", "python2", "ruby3.2", "perl5.36", "node22"]) {
        notExempt(n, v3(`/usr/bin/${n}`, [n, "x.sh"], [prog(`/usr/bin/${n}`), text("x.sh")], o));
      }
    });

    it(`at ${a}: review MINOR-4: a real path outside the system directories, or a working directory differing only in case, is not exempt`, () => {
      for (const real of ["/tmp/evil/bash", "/home/u/.local/bin/bash", "/home/u/site2/bash", "/home/u/.nvm/versions/node/v22/bin/bash", "/opt/homebrew/Cellar/bash/5.2/bin/bash", "/usr/lib/bash", "/usr/bin/sub/bash", "/usr/bin/curl"]) {
        notExempt(real, v3("/usr/local/bin/bash", ["bash", "x.sh"], [prog("/usr/local/bin/bash", real), text("x.sh")], o));
      }
      notExempt("homebrew python3 linked into its cellar", v3("/opt/homebrew/bin/python3", ["python3", "x.py"], [prog("/opt/homebrew/bin/python3", "/opt/homebrew/Cellar/python@3.12/3.12.1/bin/python3.12"), text("x.py")], o));
      for (const cwd of ["/opt/Homebrew", "/OPT/HOMEBREW/BIN", "/Opt"]) {
        notExempt(`cwd ${cwd}`, { ...v3("/opt/homebrew/bin/bash", ["bash", "/srv/x.sh"], [prog("/opt/homebrew/bin/bash"), text("/srv/x.sh")], o), cwd });
      }
      notExempt("program /usr/bin/BASH run from /usr/bin/bash", { ...v3("/usr/bin/BASH", ["bash", "/srv/x.sh"], [prog("/usr/bin/BASH"), text("/srv/x.sh")], o), cwd: "/usr/bin/bash" });
      notExempt("cwd /USR/BIN", { ...v3("/usr/bin/bash", ["bash", "/srv/x.sh"], [prog("/usr/bin/bash"), text("/srv/x.sh")], o), cwd: "/USR/BIN" });
    });
  }

  for (const a of ["tpm", "software"]) {
    const o = { assurance: a };
    it(`at ${a}: round 3: node inspect, a +-option, an argv[0] that is not the program, a shell path over a non-shell real path`, () => {
      notExempt("node inspect (decoy inspect file)", v3("/usr/bin/node", ["node", "inspect"], [prog("/usr/bin/node"), text("inspect")], o));
      notExempt("node inspect x.js", v3("/usr/bin/node", ["node", "inspect", "x.js"], [prog("/usr/bin/node"), text("inspect"), text("x.js")], o));
      notExempt("bash +O extglob x.sh", v3("/bin/bash", ["bash", "+O", "extglob", "x.sh"], [prog("/bin/bash"), text("+O"), text("x.sh")], o));
      notExempt("bash +e x.sh (+e taken for the operand)", v3("/bin/bash", ["bash", "+e", "x.sh"], [prog("/bin/bash"), text("+e"), text("x.sh")], o));
      notExempt("bash -e +O x.sh", v3("/bin/bash", ["bash", "-e", "+O", "x.sh"], [prog("/bin/bash"), text("+O"), text("x.sh")], o));
      for (const w of ["sh", "python3", "node", "rbash", "/bin/sh", "/usr/bin/bash", "./bash", "Bash", "bash ", "x"]) {
        notExempt(`argv[0] ${w} for /bin/bash`, v3("/bin/bash", [w, "x.sh"], [prog("/bin/bash"), text("x.sh")], o));
      }
      expect(deviceTrigger(v3("/bin/bash", ["/bin/bash", "x.sh"], [prog("/bin/bash"), text("x.sh")], o))).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), text("x.sh")], o))).toEqual(REVIEWABLE);
      notExempt("/bin/sh -> /usr/bin/python3 with -e", v3("/bin/sh", ["sh", "-e", "x.sh"], [prog("/bin/sh", "/usr/bin/python3"), text("x.sh")], o));
      notExempt("/bin/sh -> /usr/bin/perl with -x", v3("/bin/sh", ["sh", "-x", "x.sh"], [prog("/bin/sh", "/usr/bin/perl"), text("x.sh")], o));
      expect(deviceTrigger(v3("/bin/sh", ["sh", "-e", "x.sh"], [prog("/bin/sh", "/usr/bin/dash"), text("x.sh")], o))).toEqual(REVIEWABLE);
    });
  }

  it("an unknown, empty or wrongly cased assurance is below enclave-app-bound: the exemption and the rest of SR-D9 apply", () => {
    for (const a of ["", "ENCLAVE-APP-BOUND", "enclave", "bogus"]) {
      expect(deviceTrigger(v3("/bin/bash", ["bash", "x.sh"], [prog("/bin/bash"), text("x.sh")], { assurance: a })), a).toEqual(REVIEWABLE);
      notExempt(`./bash at ${a}`, v3(`${CWD}/bash`, ["./bash", "x.sh"], [prog(`${CWD}/bash`), text("x.sh")], { assurance: a }));
      expect(deviceTrigger(v3("/usr/bin/gh", ["gh", "x"], [GH, file("argument", `${CWD}/x`, "binary", false)], { assurance: a })).unverifiedFiles, a).toEqual([0, 1]);
    }
  });

  it("at enclave-app-bound the narrowing changes nothing (a loading option is unverified there by the option rule, not by this one)", () => {
    expect(deviceTrigger(v3("/usr/bin/bash", ["bash", "-l", "x.sh"], [prog("/usr/bin/bash"), text("x.sh")]))).toEqual({ review: true, reasons: ["text-file", "interpreter-option"], unverified: true, unverifiedFiles: [] });
    expect(deviceTrigger(v3("/usr/local/bin/bash", ["bash", "x.sh"], [prog("/usr/local/bin/bash", "/tmp/evil/bash"), text("x.sh")]))).toEqual(REVIEWABLE);
    expect(deviceTrigger(v3("/usr/bin/lua", ["lua", "x.lua"], [prog("/usr/bin/lua"), text("x.lua")]))).toEqual(REVIEWABLE);
  });
});

describe("an option word before an interpreter's script is unverified at every assurance unless it is inert (option-loading interpreters)", () => {
  const prog = (p: string, real = p) => file("program", p, "binary", false, real);
  const text = (name: string) => file("argument", name.startsWith("/") ? name : `${CWD}/${name}`, "text");
  const REVIEWABLE = { review: true, reasons: ["text-file"], unverified: false, unverifiedFiles: [] };
  /** Unverified by the option rule: the review result is `not-reviewed` / `unverified` whatever the files say. */
  const optionUnverified = (what: string, input: DeviceTriggerInput) => {
    const r = deviceTrigger(input);
    expect(r.unverified, what).toBe(true);
    expect(r.review, what).toBe(true);
    expect(r.reasons, what).toContain("interpreter-option");
  };
  /** Not unverified by the option rule (other rules may still apply below enclave-app-bound). */
  const noOptionHit = (what: string, input: DeviceTriggerInput) => {
    expect(deviceTrigger(input).reasons, what).not.toContain("interpreter-option");
  };

  /** `[what, program, argv, recorded text names]`: each must be unverified at every assurance. */
  const LOADING: Array<[string, string, string[], string[]]> = [
    ["node --title x dir", "/usr/bin/node", ["node", "--title", "x.js", "dir"], ["x.js"]],
    ["node -r m x.js", "/usr/bin/node", ["node", "-r", "m", "x.js"], ["x.js"]],
    ["node -rm x.js", "/usr/bin/node", ["node", "-rm", "x.js"], ["x.js"]],
    ["node --require ./m x.js", "/usr/bin/node", ["node", "--require", "./m", "x.js"], ["x.js"]],
    ["node --import ./m.mjs x.js", "/usr/bin/node", ["node", "--import", "./m.mjs", "x.js"], ["x.js"]],
    ["node --import=./m.mjs x.js", "/usr/bin/node", ["node", "--import=./m.mjs", "x.js"], ["x.js"]],
    ["node --loader ./m.mjs x.js", "/usr/bin/node", ["node", "--loader", "./m.mjs", "x.js"], ["x.js"]],
    ["node --experimental-loader ./m.mjs x.js", "/usr/bin/node", ["node", "--experimental-loader", "./m.mjs", "x.js"], ["x.js"]],
    ["node --env-file .env x.js", "/usr/bin/node", ["node", "--env-file", ".env", "x.js"], ["x.js"]],
    ["node --env-file=.env x.js", "/usr/bin/node", ["node", "--env-file=.env", "x.js"], ["x.js"]],
    ["node --conditions dev x.js", "/usr/bin/node", ["node", "--conditions", "dev", "x.js"], ["x.js"]],
    ["node --enable_source_maps x.js (an underscore spelling is not on the list)", "/usr/bin/node", ["node", "--enable_source_maps", "x.js"], ["x.js"]],
    ["node --max-old-space-size=4096x x.js", "/usr/bin/node", ["node", "--max-old-space-size=4096x", "x.js"], ["x.js"]],
    ["node -e code -r ./m (an option after inline code)", "/usr/bin/node", ["node", "-e", "1", "-r", "./m"], []],
    ["node -i", "/usr/bin/node", ["node", "-i"], []],
    ["ruby -r./evil x.rb", "/usr/bin/ruby", ["ruby", "-r./evil", "x.rb"], ["x.rb"]],
    ["ruby -r ./evil x.rb", "/usr/bin/ruby", ["ruby", "-r", "./evil", "x.rb"], ["x.rb"]],
    ["ruby -I. x.rb", "/usr/bin/ruby", ["ruby", "-I.", "x.rb"], ["x.rb"]],
    ["ruby -S x", "/usr/bin/ruby", ["ruby", "-S", "x"], ["x"]],
    ["ruby -wr./evil x.rb", "/usr/bin/ruby", ["ruby", "-wr./evil", "x.rb"], ["x.rb"]],
    ["ruby -n x.rb", "/usr/bin/ruby", ["ruby", "-n", "x.rb"], ["x.rb"]],
    ["perl -MEvil x.pl", "/usr/bin/perl", ["perl", "-MEvil", "x.pl"], ["x.pl"]],
    ["perl -mEvil x.pl", "/usr/bin/perl", ["perl", "-mEvil", "x.pl"], ["x.pl"]],
    ["perl -I. x.pl", "/usr/bin/perl", ["perl", "-I.", "x.pl"], ["x.pl"]],
    ["perl -S x", "/usr/bin/perl", ["perl", "-S", "x"], ["x"]],
    ["perl -d x.pl", "/usr/bin/perl", ["perl", "-d", "x.pl"], ["x.pl"]],
    ["perl -wMEvil x.pl", "/usr/bin/perl", ["perl", "-wMEvil", "x.pl"], ["x.pl"]],
    ["perl -F/x/ -ane code", "/usr/bin/perl", ["perl", "-F/x/", "-ane", "print"], []],
    ["perl -e code -MEvil (an option after inline code)", "/usr/bin/perl", ["perl", "-e", "print 1", "-MEvil"], []],
    ["bash -l x.sh", "/usr/bin/bash", ["bash", "-l", "x.sh"], ["x.sh"]],
    ["bash -el x.sh", "/usr/bin/bash", ["bash", "-el", "x.sh"], ["x.sh"]],
    ["bash --login x.sh", "/usr/bin/bash", ["bash", "--login", "x.sh"], ["x.sh"]],
    ["bash --rcfile f x.sh", "/usr/bin/bash", ["bash", "--rcfile", "f", "x.sh"], ["x.sh"]],
    ["bash --init-file f x.sh", "/usr/bin/bash", ["bash", "--init-file", "f", "x.sh"], ["x.sh"]],
    ["bash -i x.sh", "/usr/bin/bash", ["bash", "-i", "x.sh"], ["x.sh"]],
    ["bash -o pipefail x.sh", "/usr/bin/bash", ["bash", "-o", "pipefail", "x.sh"], ["x.sh"]],
    ["bash +O extglob x.sh", "/usr/bin/bash", ["bash", "+O", "extglob", "x.sh"], ["x.sh"]],
    ["bash -- x.sh", "/usr/bin/bash", ["bash", "--", "x.sh"], ["x.sh"]],
    ["bash -lc code", "/usr/bin/bash", ["bash", "-lc", "echo hi"], []],
    ["bash -c -l code (an option after -c is still an option)", "/usr/bin/bash", ["bash", "-c", "-l", "echo hi"], []],
    ["zsh -l x.sh", "/bin/zsh", ["zsh", "-l", "x.sh"], ["x.sh"]],
    ["sh -s (stdin)", "/bin/sh", ["sh", "-s"], []],
    ["python3 -X importtime x.py", "/usr/bin/python3", ["python3", "-X", "importtime", "x.py"], ["x.py"]],
    ["python3 -Ximporttime x.py", "/usr/bin/python3", ["python3", "-Ximporttime", "x.py"], ["x.py"]],
    ["python3 -W ignore x.py", "/usr/bin/python3", ["python3", "-W", "ignore", "x.py"], ["x.py"]],
    ["python3 -W error::evil.Warn x.py", "/usr/bin/python3", ["python3", "-W", "error::evil.Warn", "x.py"], ["x.py"]],
    ["python3 -m evil", "/usr/bin/python3", ["python3", "-m", "evil"], []],
    ["python3 -O x.py", "/usr/bin/python3", ["python3", "-O", "x.py"], ["x.py"]],
    ["python3 -i x.py", "/usr/bin/python3", ["python3", "-i", "x.py"], ["x.py"]],
    ["python3 - x.py (stdin)", "/usr/bin/python3", ["python3", "-", "x.py"], ["x.py"]],
    ["python3 -uX dev x.py", "/usr/bin/python3", ["python3", "-uX", "dev", "x.py"], ["x.py"]],
    // a script word starting with - or + after inert options is an option, not the script
    ["bash -e -evil.sh", "/usr/bin/bash", ["bash", "-e", "-evil.sh"], ["-evil.sh"]],
    ["bash -e +evil.sh", "/usr/bin/bash", ["bash", "-e", "+evil.sh"], ["+evil.sh"]],
    ["python3 -u -evil.py", "/usr/bin/python3", ["python3", "-u", "-evil.py"], ["-evil.py"]],
    ["node +x.js", "/usr/bin/node", ["node", "+x.js"], ["+x.js"]],
    ["ruby -w -x.rb", "/usr/bin/ruby", ["ruby", "-w", "-x.rb"], ["-x.rb"]],
  ];

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: every option that loads code, takes a code operand or changes what runs leaves the request unverified`, () => {
      for (const [what, p, argv, names] of LOADING) optionUnverified(what, v3(p, argv, [prog(p), ...names.map(text)], o));
    });

    it(`at ${a}: an argv[0] login mark, an argv[0] or real path naming the interpreter, and other spellings of a listed family count`, () => {
      optionUnverified("-bash x.sh (argv[0] login mark)", v3("/usr/bin/bash", ["-bash", "x.sh"], [prog("/usr/bin/bash"), text("x.sh")], o));
      optionUnverified("argv[0] node over another program", v3("/usr/local/bin/tool", ["node", "-r", "./m", "x.js"], [prog("/usr/local/bin/tool"), text("x.js")], o));
      optionUnverified("real path node", v3("/usr/local/bin/n", ["n", "-r", "./m", "x.js"], [prog("/usr/local/bin/n", "/usr/bin/node"), text("x.js")], o));
      for (const [p, argv] of [
        ["/usr/bin/nodejs", ["nodejs", "-r", "./m", "x.js"]],
        ["/usr/bin/node22", ["node22", "--import", "./m", "x.js"]],
        ["/usr/bin/python3.12", ["python3.12", "-X", "importtime", "x.js"]],
        ["/usr/bin/python3.13t", ["python3.13t", "-m", "evil", "x.js"]],
        ["/usr/bin/ruby3.2", ["ruby3.2", "-r./evil", "x.js"]],
        ["/usr/bin/perl5.36", ["perl5.36", "-MEvil", "x.js"]],
        ["/usr/local/bin/bash-5.2", ["bash-5.2", "-l", "x.js"]],
        ["/bin/ksh93", ["ksh93", "-l", "x.js"]],
        ["/bin/dash", ["dash", "-l", "x.js"]],
        ["/usr/bin/Ruby", ["Ruby", "-I.", "x.js"]],
      ] as const) {
        optionUnverified(p, v3(p, [...argv], [prog(p), text("x.js")], o));
      }
    });

    it(`at ${a}: an interpreter run by a wrapper or env with a loading option, or NODE_OPTIONS set by one, is unverified`, () => {
      const env = prog("/usr/bin/env");
      optionUnverified("env node -r ./m x.js", v3("/usr/bin/env", ["env", "node", "-r", "./m", "x.js"], [env, text("x.js")], o));
      optionUnverified("env FOO=1 perl -MEvil x.pl", v3("/usr/bin/env", ["env", "FOO=1", "perl", "-MEvil", "x.pl"], [env, text("x.pl")], o));
      optionUnverified("timeout 5 bash -l x.sh", v3("/usr/bin/timeout", ["timeout", "5", "bash", "-l", "x.sh"], [prog("/usr/bin/timeout"), text("x.sh")], o));
      optionUnverified("sudo -u bob /usr/bin/ruby -I. x.rb", v3("/usr/bin/sudo", ["sudo", "-u", "bob", "/usr/bin/ruby", "-I.", "x.rb"], [prog("/usr/bin/sudo"), text("x.rb")], o));
      for (const value of ["--require=./m", "-r ./m", "-r./m", "--import ./m.mjs", "--loader=./m.mjs", "--experimental-loader ./m.mjs", "--inspect", "--inspect-brk=0", "--max-old-space-size=4096 --require ./m", "\"--require\" ./m", "--conditions=dev"]) {
        optionUnverified(`env NODE_OPTIONS=${value} node x.js`, v3("/usr/bin/env", ["env", `NODE_OPTIONS=${value}`, "node", "x.js"], [env, text("x.js")], o));
      }
      optionUnverified("env NODE_OPTIONS=-r./m npm test", v3("/usr/bin/env", ["env", "NODE_OPTIONS=-r./m", "npm", "test"], [env], o));
    });

    it(`at ${a}: an inert option, inline code, or an option word after the script, is not an option hit`, () => {
      for (const [what, p, argv, names] of [
        ["bash x.sh", "/usr/bin/bash", ["bash", "x.sh"], ["x.sh"]],
        ["bash -eux x.sh", "/usr/bin/bash", ["bash", "-eux", "x.sh"], ["x.sh"]],
        ["bash -e -u -x x.sh", "/usr/bin/bash", ["bash", "-e", "-u", "-x", "x.sh"], ["x.sh"]],
        ["bash x.sh -l --login (the script's own arguments)", "/usr/bin/bash", ["bash", "x.sh", "-l", "--login"], ["x.sh"]],
        ["python3 -u x.py", "/usr/bin/python3", ["python3", "-u", "x.py"], ["x.py"]],
        ["python3 -B -E -s -I x.py", "/usr/bin/python3", ["python3", "-B", "-E", "-s", "-I", "x.py"], ["x.py"]],
        ["python3 -uB x.py", "/usr/bin/python3", ["python3", "-uB", "x.py"], ["x.py"]],
        ["python3 x.py -X importtime -m evil", "/usr/bin/python3", ["python3", "x.py", "-X", "importtime", "-m", "evil"], ["x.py"]],
        ["node --enable-source-maps x.js", "/usr/bin/node", ["node", "--enable-source-maps", "x.js"], ["x.js"]],
        ["node --no-warnings --trace-warnings --trace-deprecation --trace-uncaught x.js", "/usr/bin/node", ["node", "--no-warnings", "--trace-warnings", "--trace-deprecation", "--trace-uncaught", "x.js"], ["x.js"]],
        ["node --max-old-space-size=4096 x.js", "/usr/bin/node", ["node", "--max-old-space-size=4096", "x.js"], ["x.js"]],
        ["node x.js -r ./m --inspect", "/usr/bin/node", ["node", "x.js", "-r", "./m", "--inspect"], ["x.js"]],
        ["perl -w x.pl", "/usr/bin/perl", ["perl", "-w", "x.pl"], ["x.pl"]],
        ["perl -wT x.pl", "/usr/bin/perl", ["perl", "-wT", "x.pl"], ["x.pl"]],
        ["ruby -w x.rb", "/usr/bin/ruby", ["ruby", "-w", "x.rb"], ["x.rb"]],
        ["ruby -W0 x.rb", "/usr/bin/ruby", ["ruby", "-W0", "x.rb"], ["x.rb"]],
      ] as Array<[string, string, string[], string[]]>) {
        noOptionHit(what, v3(p, argv, [prog(p), ...names.map(text)], o));
      }
      // inline code is code the reviewer reads in argv (rule (3)); it is not an option that loads
      for (const [p, argv] of [
        ["/usr/bin/bash", ["bash", "-c", "echo hi"]],
        ["/usr/bin/bash", ["bash", "-ec", "echo hi", "name", "-l"]],
        ["/usr/bin/python3", ["python3", "-c", "print(1)", "-m", "x"]],
        ["/usr/bin/python3", ["python3", "-uc", "print(1)"]],
        ["/usr/bin/python3", ["python3", "-cprint(1)"]],
        ["/usr/bin/node", ["node", "-e", "1"]],
        ["/usr/bin/node", ["node", "-pe", "1"]],
        ["/usr/bin/node", ["node", "--eval=1"]],
        ["/usr/bin/node", ["node", "--print", "1"]],
        ["/usr/bin/perl", ["perl", "-e", "print 1"]],
        ["/usr/bin/perl", ["perl", "-we", "print 1", "-E", "say 1"]],
        ["/usr/bin/perl", ["perl", "-eprint"]],
        ["/usr/bin/ruby", ["ruby", "-e", "puts 1"]],
        ["/usr/bin/ruby", ["ruby", "-w", "-eputs 1"]],
      ] as Array<[string, string[]]>) {
        const r = deviceTrigger(v3(p, argv, [prog(p)], o));
        expect(r.reasons, argv.join(" ")).toContain("inline");
        expect(r.reasons, argv.join(" ")).not.toContain("interpreter-option");
      }
      // a wrapper over an honest interpreter, NODE_OPTIONS with an inert value, and a plain program are not hits
      noOptionHit("env node x.js", v3("/usr/bin/env", ["env", "node", "x.js"], [prog("/usr/bin/env"), text("x.js")], o));
      noOptionHit("timeout 5 bash -e x.sh", v3("/usr/bin/timeout", ["timeout", "5", "bash", "-e", "x.sh"], [prog("/usr/bin/timeout"), text("x.sh")], o));
      noOptionHit("env NODE_OPTIONS=--max-old-space-size=4096 node x.js", v3("/usr/bin/env", ["env", "NODE_OPTIONS=--max-old-space-size=4096", "node", "x.js"], [prog("/usr/bin/env"), text("x.js")], o));
      noOptionHit("env NODE_OPTIONS= node x.js", v3("/usr/bin/env", ["env", "NODE_OPTIONS=", "node", "x.js"], [prog("/usr/bin/env"), text("x.js")], o));
      // not under a wrapper, a later word is the program's own argument (gh, grep), never an interpreter run
      noOptionHit("gh search code bash -l", v3("/usr/bin/gh", ["gh", "search", "code", "bash", "-l"], [GH], o));
      noOptionHit("grep -r node -I .", v3("/usr/bin/grep", ["grep", "-r", "node", "-I", "."], [prog("/usr/bin/grep")], o));
      noOptionHit("gh with NODE_OPTIONS=-r./m as an argument", v3("/usr/bin/gh", ["gh", "issue", "comment", "NODE_OPTIONS=-r./m"], [GH], o));
      noOptionHit("deno run -A x.ts (not a listed family)", v3("/usr/local/bin/deno", ["deno", "run", "-A", "x.ts"], [prog("/usr/local/bin/deno"), text("x.ts")], o));
    });

    it(`at ${a}: a revision 1/2 body with a loading option is unverified too`, () => {
      const r = deviceTrigger(legacy("/usr/bin/node", ["node", "-r", "./m", "x.js"], 1, a));
      expect(r.unverified).toBe(true);
      expect(r.reasons).toContain("interpreter-option");
      expect(deviceTrigger(legacy("/usr/bin/node", ["node", "x.js"], 1, a)).unverified).toBe(false);
    });
  }

  it("at enclave-app-bound the honest no-option shapes and the shell flag clusters stay reviewable", () => {
    for (const [p, argv, s] of [
      ["/bin/bash", ["bash", "x.sh"], "x.sh"], ["/bin/bash", ["bash", "-eu", "x.sh"], "x.sh"], ["/bin/sh", ["sh", "-eux", "x.sh"], "x.sh"],
      ["/usr/bin/python3", ["python3", "x.py"], "x.py"], ["/usr/bin/python3", ["python3", "-u", "x.py"], "x.py"],
      ["/usr/local/bin/node", ["node", "x.js"], "x.js"], ["/usr/local/bin/node", ["node", "--enable-source-maps", "x.js"], "x.js"],
      ["/usr/bin/perl", ["perl", "-w", "x.pl"], "x.pl"], ["/usr/bin/ruby", ["ruby", "-w", "x.rb"], "x.rb"],
    ] as Array<[string, string[], string]>) {
      expect(deviceTrigger(v3(p, argv, [prog(p), text(s)])), argv.join(" ")).toEqual(REVIEWABLE);
    }
  });

  it("below enclave-app-bound the system-interpreter exemption is unchanged: an inert non-shell option still leaves the program record unverified, without an option hit", () => {
    for (const a of ["tpm", "software"]) {
      expect(deviceTrigger(v3("/bin/bash", ["bash", "-eu", "x.sh"], [prog("/bin/bash"), text("x.sh")], { assurance: a })), a).toEqual(REVIEWABLE);
      expect(deviceTrigger(v3("/usr/bin/python3", ["python3", "-u", "x.py"], [prog("/usr/bin/python3"), text("x.py")], { assurance: a })), a).toEqual({ review: true, reasons: ["text-file", "unverified-file"], unverified: true, unverifiedFiles: [0] });
    }
  });

  it("an option hit alone carries no file index: unverifiedFiles lists files only", () => {
    expect(deviceTrigger(v3("/usr/bin/bash", ["bash", "-l", "x.sh"], [prog("/usr/bin/bash"), text("x.sh")]))).toEqual({ review: true, reasons: ["text-file", "interpreter-option"], unverified: true, unverifiedFiles: [] });
  });
});

describe("a variable that makes an interpreter load other code, set under a wrapper, is an interpreter-option hit at every assurance", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const text = (name: string) => file("argument", `${CWD}/${name}`, "text");
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };
  /** Every name or prefix of PROTOCOL §14.1's code-loading list, as one assignment. */
  const NAMES = [
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "GCONV_PATH", "GLIBC_TUNABLES", "MALLOC_CONF",
    "NODE_PATH", "NPM_CONFIG_SCRIPT_SHELL", "npm_config_node_options",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSAFEPATH",
    "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERLLIB",
    "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "ZDOTDIR",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
    "LUA_INIT", "LUA_INIT_5_4", "LUA_PATH", "LUA_PATH_5_4", "LUA_CPATH",
    "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "PP_ANYTHING",
    "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "EDITOR", "VISUAL", "PAGER", "XDG_CONFIG_HOME", "TERMINFO",
  ];

  for (const a of ASSURANCES) {
    const o = { assurance: a };
    it(`at ${a}: each listed name set by env, sudo or another listed wrapper makes the request unverified`, () => {
      for (const n of NAMES) {
        hitFor(`env ${n}=./x bash x.sh`, v3("/usr/bin/env", ["env", `${n}=./x`, "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), true);
      }
      hitFor("env -i BASH_ENV=./rc bash x.sh", v3("/usr/bin/env", ["env", "-i", "BASH_ENV=./rc", "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), true);
      hitFor("env -- PERL5OPT=-MEvil perl x.pl", v3("/usr/bin/env", ["env", "--", "PERL5OPT=-MEvil", "perl", "x.pl"], [prog("/usr/bin/env"), text("x.pl")], o), true);
      hitFor("sudo RUBYOPT=-r./evil ruby x.rb", v3("/usr/bin/sudo", ["sudo", "RUBYOPT=-r./evil", "ruby", "x.rb"], [prog("/usr/bin/sudo"), text("x.rb")], o), true);
      hitFor("timeout 5 env PYTHONPATH=. python3 x.py", v3("/usr/bin/timeout", ["timeout", "5", "env", "PYTHONPATH=.", "python3", "x.py"], [prog("/usr/bin/timeout"), text("x.py")], o), true);
      hitFor("argv[0] env over another program", v3("/usr/local/bin/e", ["env", "PYTHONSTARTUP=./s.py", "python3", "x.py"], [prog("/usr/local/bin/e"), text("x.py")], o), true);
      hitFor("env PYTHONPATH=. gh (any command: the variable is still passed)", v3("/usr/bin/env", ["env", "PYTHONPATH=.", "gh", "x"], [prog("/usr/bin/env")], o), true);
      hitFor("lower-case spelling Bash_Env", v3("/usr/bin/env", ["env", "Bash_Env=./rc", "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), true);
    });

    it(`at ${a}: other variables, empty values, and the same words outside a wrapper are not hits`, () => {
      // the inert names and empty values (other names are hits since the rule became an allowlist; see below)
      for (const w of ["NODE_ENV=production", "LANG=C", "TZ=UTC", "LANG=", "TZ="]) {
        hitFor(`env ${w} bash x.sh`, v3("/usr/bin/env", ["env", w, "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), false);
      }
      hitFor("gh … BASH_ENV=./rc (a plain program's argument)", v3("/usr/bin/gh", ["gh", "issue", "comment", "BASH_ENV=./rc"], [GH], o), false);
      hitFor("bash x.sh PERL5OPT=-MEvil (the script's argument)", v3("/usr/bin/bash", ["bash", "x.sh", "PERL5OPT=-MEvil"], [prog("/usr/bin/bash"), text("x.sh")], o), false);
    });
  }
});

describe("routes round the option rule are closed (security review of the option and variable rules)", () => {
  const prog = (p: string, real = p) => file("program", p, "binary", false, real);
  const text = (name: string) => file("argument", `${CWD}/${name}`, "text");
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: node -p / --print take no option word for code: a glued loader after them is read`, () => {
      for (const argv of [
        ["node", "-p", "--require=./evil.cjs", "x.js"], ["node", "--print", "--import=./evil.mjs", "x.js"],
        ["node", "-pe", "--require=./evil.cjs", "x.js"], ["node", "-e", "--import=./m", "x.js"], ["node", "--eval", "-r./m", "x.js"],
      ]) hitFor(argv.join(" "), v3("/usr/bin/node", argv, [prog("/usr/bin/node"), text("x.js")], o), true);
      // honest inline code still ends the scan at its code word
      for (const argv of [["node", "-p", "1+1"], ["node", "--print", "process.version"], ["node", "-e", "1", "x"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/node", argv, [prog("/usr/bin/node")], o), false);
      }
    });

    it(`at ${a}: under a wrapper, runner or dispatcher, any non-empty assignment is a hit unless its name is on the inert list`, () => {
      const env = (w: string) => v3("/usr/bin/env", ["env", w, "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o);
      for (const w of ["PATH=./evil", "BASH_FUNC_echo%%=() { /bin/echo EVIL; }", "HOME=./evilhome", "OPENSSL_CONF=./o.cnf", "OPENSSL_MODULES=.", "GEM_HOME=.", "GEM_PATH=.", "BUNDLE_GEMFILE=./G", "FPATH=.", "IFS=x", "LESSOPEN=|./x %s", "BROWSER=./x", "SSH_ASKPASS=./x", "TS_NODE_PROJECT=.", "KSH_ENV=./x", "FOO=1", "MY_PYTHONPATH=.", "PATHX=1", "ENVIRONMENT=prod", "=x", "1PYTHONPATH=.", "lang=C", "node_env=x", "DEBUG=x"]) {
        hitFor(`env ${w} bash x.sh`, env(w), true);
      }
      for (const w of ["NODE_ENV=production", "CI=true", "TZ=UTC", "LANG=C.UTF-8", "LANGUAGE=en", "LC_ALL=C", "LC_CTYPE=C", "TERM=xterm-256color", "NO_COLOR=1", "FORCE_COLOR=0", "CLICOLOR=1", "CLICOLOR_FORCE=1", "COLUMNS=80", "LINES=24", "LANG=", "NODE_ENV=", "NODE_OPTIONS=", "NODE_OPTIONS=--max-old-space-size=4096"]) {
        hitFor(`env ${w} bash x.sh`, env(w), false);
      }
      // options with = and paths with = are not assignments
      hitFor("timeout 5 bash x.sh --mode=prod", v3("/usr/bin/timeout", ["timeout", "5", "bash", "x.sh", "--mode=prod"], [prog("/usr/bin/timeout"), text("x.sh")], o), false);
      hitFor("timeout 30 curl https://x/?q=1", v3("/usr/bin/timeout", ["timeout", "30", "curl", "https://x/?q=1"], [prog("/usr/bin/timeout")], o), false);
      // behind a runner too (make variables can run code: SHELL=, CC=)
      hitFor("make SHELL=./evil", v3("/usr/bin/make", ["make", "SHELL=./evil"], [prog("/usr/bin/make")], o), true);
      hitFor("make PYTHONPATH=.", v3("/usr/bin/make", ["make", "PYTHONPATH=."], [prog("/usr/bin/make")], o), true);
      hitFor("make CI=true test", v3("/usr/bin/make", ["make", "CI=true", "test"], [prog("/usr/bin/make")], o), false);
      // a plain program's argument is still not read
      hitFor("gh issue comment PATH=./evil", v3("/usr/bin/gh", ["gh", "issue", "comment", "PATH=./evil"], [GH], o), false);
    });

    it(`at ${a}: the later-word scan runs behind runners and behind busybox, toybox, su and runuser`, () => {
      for (const [p, argv, s] of [
        ["/usr/local/bin/npx", ["npx", "node", "--title", "x.js", "dir"], "x.js"],
        ["/usr/local/bin/pnpm", ["pnpm", "exec", "node", "--title", "x.js", "dir"], "x.js"],
        ["/usr/local/bin/yarn", ["yarn", "node", "--title", "x.js", "dir"], "x.js"],
        ["/usr/local/bin/corepack", ["corepack", "yarn", "node", "--title", "x.js", "dir"], "x.js"],
        ["/usr/local/bin/uv", ["uv", "run", "python", "-X", "x.py", "dir"], "x.py"],
        ["/usr/local/bin/npm", ["npm", "exec", "--", "node", "-r", "./m", "x.js"], "x.js"],
        ["/bin/busybox", ["busybox", "sh", "-l", "x.sh"], "x.sh"],
        ["/bin/toybox", ["toybox", "sh", "-l", "x.sh"], "x.sh"],
        ["/sbin/runuser", ["runuser", "-u", "bob", "--", "bash", "-l", "x.sh"], "x.sh"],
        ["/bin/su", ["su", "bob", "-s", "/bin/bash"], "x.sh"],
        ["/usr/local/bin/npx", ["npx", "env", "PATH=./evil", "bash", "x.sh"], "x.sh"],
      ] as Array<[string, string[], string]>) {
        hitFor(argv.join(" "), v3(p, argv, [prog(p), text(s)], o), true);
      }
      hitFor("npx node x.js (honest)", v3("/usr/local/bin/npx", ["npx", "node", "x.js"], [prog("/usr/local/bin/npx"), text("x.js")], o), false);
      hitFor("busybox sh x.sh (honest)", v3("/bin/busybox", ["busybox", "sh", "x.sh"], [prog("/bin/busybox"), text("x.sh")], o), false);
      hitFor("npm run build (honest)", v3("/usr/local/bin/npm", ["npm", "run", "build"], [prog("/usr/local/bin/npm")], o), false);
    });

    it(`at ${a}: a wrapper that runs its command from one word (env -S, script -c, flock -c, su -c, sudo -s/-i, watch, xargs over a bare interpreter) is a hit`, () => {
      for (const [p, argv] of [
        ["/usr/bin/env", ["env", "-S", "node -r ./evil.js x.js"]],
        ["/usr/bin/env", ["env", "-S bash -l x.sh"]],
        ["/usr/bin/env", ["env", "-iS", "bash x.sh"]],
        ["/usr/bin/env", ["env", "--split-string=bash -l x.sh"]],
        ["/usr/bin/env", ["env", "--split-string", "bash x.sh"]],
        ["/usr/bin/env", ["env", "-u", "X", "-S", "bash x.sh"]],
        ["/usr/bin/script", ["script", "-c", "bash -l x.sh"]],
        ["/usr/bin/script", ["script", "-qc", "bash x.sh", "/dev/null"]],
        ["/usr/bin/script", ["script", "--command=bash x.sh"]],
        ["/usr/bin/flock", ["flock", "l", "-c", "node -r ./m x.js"]],
        ["/usr/bin/watch", ["watch", "bash -l x.sh"]],
        ["/usr/bin/watch", ["watch", "-n", "5", "bash x.sh"]],
        ["/bin/su", ["su", "bob", "-c", "bash -l x.sh"]],
        ["/sbin/runuser", ["runuser", "-u", "bob", "--command=bash x.sh"]],
        ["/usr/bin/sudo", ["sudo", "-s", "bash x.sh"]],
        ["/usr/bin/sudo", ["sudo", "-i", "bash", "x.sh"]],
        ["/usr/bin/sudo", ["sudo", "--login", "bash", "x.sh"]],
        ["/usr/bin/xargs", ["xargs", "bash"]],
        ["/usr/bin/xargs", ["xargs", "-0", "node"]],
        ["/usr/bin/xargs", ["xargs", "python3", "-u"]],
        ["/usr/bin/timeout", ["timeout", "5", "env", "-S", "bash x.sh"]],
      ] as Array<[string, string[]]>) {
        hitFor(argv.join(" "), v3(p, argv, [prog(p)], o), true);
      }
      // the same wrappers with separate words and an honest interpreter are not hits
      hitFor("watch -x bash x.sh", v3("/usr/bin/watch", ["watch", "-x", "bash", "x.sh"], [prog("/usr/bin/watch"), text("x.sh")], o), false);
      // xargs bash x.sh is a hit since any interpreter behind xargs is (see the round 5 describe)
      hitFor("xargs bash x.sh", v3("/usr/bin/xargs", ["xargs", "bash", "x.sh"], [prog("/usr/bin/xargs"), text("x.sh")], o), true);
      hitFor("env -u X bash x.sh", v3("/usr/bin/env", ["env", "-u", "X", "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), false);
      hitFor("sudo -u bob bash x.sh", v3("/usr/bin/sudo", ["sudo", "-u", "bob", "bash", "x.sh"], [prog("/usr/bin/sudo"), text("x.sh")], o), false);
      hitFor("env bash x.sh -S (the script's argument)", v3("/usr/bin/env", ["env", "bash", "x.sh", "-S"], [prog("/usr/bin/env"), text("x.sh")], o), false);
    });

    it(`at ${a}: argv[0] with any number of leading dashes over a listed family is a login mark`, () => {
      for (const w of ["--bash", "---bash", "-bash", "--x"]) {
        hitFor(`${w} over /usr/bin/bash`, v3("/usr/bin/bash", [w, "x.sh"], [prog("/usr/bin/bash"), text("x.sh")], o), true);
      }
      hitFor("--python3 over another program", v3("/usr/local/bin/p", ["--python3", "x.py"], [prog("/usr/local/bin/p"), text("x.py")], o), true);
      hitFor("-gh over gh (not a family)", v3("/usr/bin/gh", ["-gh", "x"], [GH], o), false);
    });
  }

  it("node Inspect (a file named Inspect) is refused by the inline rule in any case, so at tpm it is unverified, not exempt", () => {
    const r = deviceTrigger(v3("/usr/bin/node", ["node", "Inspect"], [prog("/usr/bin/node"), text("Inspect")], { assurance: "tpm" }));
    expect(r.unverified).toBe(true);
    expect(r.unverifiedFiles).toEqual([0]);
    expect(r.reasons).toContain("inline");
  });
});

describe("the last routes round the variable rule (security review, round 2)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const text = (name: string) => file("argument", `${CWD}/${name}`, "text");
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: an assignment off the inert list is a hit whatever its value, empty included (env PATH= runs ./bash)`, () => {
      for (const [p, argv] of [
        ["/usr/bin/env", ["env", "PATH=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "PATH=", "node", "x.sh"]],
        ["/usr/bin/sudo", ["sudo", "PATH=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "FOO=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "BASH_ENV=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "PYTHONPATH=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "IFS=", "bash", "x.sh"]],
        ["/usr/bin/env", ["env", "BASH_FUNC_f%%=", "bash", "x.sh"]],
      ] as Array<[string, string[]]>) {
        hitFor(argv.join(" "), v3(p, argv, [prog(p), text("x.sh")], o), true);
      }
    });

    it(`at ${a}: env -a / --argv0 in any spelling is a hit`, () => {
      for (const argv of [
        ["env", "-a", "-bash", "bash", "x.sh"], ["env", "-a-bash", "bash", "x.sh"], ["env", "-ia", "-bash", "bash", "x.sh"],
        ["env", "--argv0=-bash", "bash", "x.sh"], ["env", "--argv0", "-bash", "bash", "x.sh"], ["env", "--arg=-bash", "bash", "x.sh"], ["env", "--a", "x", "bash", "x.sh"],
        ["env", "-u", "X", "-a", "x", "bash", "x.sh"],
      ]) hitFor(argv.join(" "), v3("/usr/bin/env", argv, [prog("/usr/bin/env"), text("x.sh")], o), true);
      hitFor("env -u a bash x.sh (a is -u's value)", v3("/usr/bin/env", ["env", "-u", "a", "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), false);
    });

    it(`at ${a}: arch -e with a glued assignment is read as that assignment`, () => {
      for (const argv of [["arch", "-eBASH_ENV=./rc", "bash", "x.sh"], ["arch", "-x86_64", "-ePATH=", "bash", "x.sh"], ["arch", "-e", "BASH_ENV=./rc", "bash", "x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/arch", argv, [prog("/usr/bin/arch"), text("x.sh")], o), true);
      }
      hitFor("arch -eLANG=C bash x.sh (inert)", v3("/usr/bin/arch", ["arch", "-eLANG=C", "bash", "x.sh"], [prog("/usr/bin/arch"), text("x.sh")], o), false);
      hitFor("arch -arm64 bash x.sh", v3("/usr/bin/arch", ["arch", "-arm64", "bash", "x.sh"], [prog("/usr/bin/arch"), text("x.sh")], o), false);
    });

    it(`at ${a}: sudo -R / --chroot is a hit (the interpreter itself changes)`, () => {
      for (const argv of [["sudo", "-R", "./root", "bash", "x.sh"], ["sudo", "-R./root", "bash", "x.sh"], ["sudo", "-nR", "./root", "bash", "x.sh"], ["sudo", "--chroot=./root", "bash", "x.sh"], ["sudo", "--chroot", "./root", "bash", "x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/sudo", argv, [prog("/usr/bin/sudo"), text("x.sh")], o), true);
      }
      hitFor("sudo -u R bash x.sh (R is -u's value)", v3("/usr/bin/sudo", ["sudo", "-u", "R", "bash", "x.sh"], [prog("/usr/bin/sudo"), text("x.sh")], o), false);
    });
  }
});

describe("BSD env -P, sudo's value-less long options, and script without a command (security review, round 3)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const text = (name: string) => file("argument", `${CWD}/${name}`, "text");
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: env -P altpath (the command is looked up there) is a hit in any spelling`, () => {
      for (const argv of [["env", "-P", "./evil", "bash", "x.sh"], ["env", "-P./evil", "bash", "x.sh"], ["env", "-iP", "./evil", "bash", "x.sh"], ["env", "-u", "X", "-P", "./evil", "bash", "x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/env", argv, [prog("/usr/bin/env"), text("x.sh")], o), true);
      }
      hitFor("env -u P bash x.sh (P is -u's value)", v3("/usr/bin/env", ["env", "-u", "P", "bash", "x.sh"], [prog("/usr/bin/env"), text("x.sh")], o), false);
    });

    it(`at ${a}: sudo's long flags take no value, so a hit after them is still read`, () => {
      for (const argv of [
        ["sudo", "--non-interactive", "-R", "./root", "bash", "x.sh"], ["sudo", "--set-home", "-s"], ["sudo", "--preserve-env", "-i", "bash", "x.sh"],
        ["sudo", "--background", "--bell", "--preserve-groups", "--no-update", "--stdin", "--askpass", "-s"], ["sudo", "--non", "-R", "./root", "bash", "x.sh"],
        ["sudo", "--user", "bob", "-s"], ["sudo", "--user=bob", "--chroot=./r", "bash", "x.sh"], ["sudo", "-nE", "-R./r", "bash", "x.sh"], ["sudo", "-hhost", "-s"],
        ["sudo", "--frobnicate", "bash", "x.sh"], ["sudo", "--p", "bash", "x.sh"],
      ]) hitFor(argv.join(" "), v3("/usr/bin/sudo", argv, [prog("/usr/bin/sudo"), text("x.sh")], o), true);
      for (const argv of [["sudo", "--non-interactive", "bash", "x.sh"], ["sudo", "--preserve-env=HOME", "-u", "bob", "bash", "x.sh"], ["sudo", "--user", "-s", "bash", "x.sh"], ["sudo", "-C", "3", "bash", "x.sh"], ["sudo", "--close-from", "3", "-n", "bash", "x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/sudo", argv, [prog("/usr/bin/sudo"), text("x.sh")], o), false);
      }
    });

    it(`at ${a}: script without a command runs a shell, so it is a hit`, () => {
      for (const argv of [["script"], ["script", "out.txt"], ["script", "-q", "out.txt"], ["script", "-a", "-q"], ["script", "-c", "bash x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/script", argv, [prog("/usr/bin/script")], o), true);
      }
      hitFor("timeout 5 script out.txt", v3("/usr/bin/timeout", ["timeout", "5", "script", "out.txt"], [prog("/usr/bin/timeout")], o), true);
      hitFor("script -q /dev/null bash x.sh (a command as separate words)", v3("/usr/bin/script", ["script", "-q", "/dev/null", "bash", "x.sh"], [prog("/usr/bin/script"), text("x.sh")], o), false);
    });
  }
});

describe("an interpreter with no script and no inline code reads stdin, and sudo -h takes a separate host (security review, round 4)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: a named family with no script and no code is a hit`, () => {
      for (const [p, argv] of [
        ["/bin/bash", ["bash"]], ["/usr/bin/python3", ["python3"]], ["/usr/bin/node", ["node"]], ["/usr/bin/perl", ["perl", "-w"]],
        ["/bin/bash", ["bash", "-eu"]], ["/usr/bin/ruby", ["ruby", "-w"]], ["/usr/bin/python3", ["python3", "-u", "-B"]], ["/usr/bin/node", ["node", "--no-warnings"]],
      ] as Array<[string, string[]]>) hitFor(argv.join(" "), v3(p, argv, [prog(p)], o), true);
      // inline code that runs out of words is code, not stdin
      for (const [p, argv] of [
        ["/usr/bin/node", ["node", "-e", "1"]], ["/usr/bin/node", ["node", "-p", "1"]], ["/usr/bin/node", ["node", "--eval=1"]],
        ["/usr/bin/perl", ["perl", "-e", "print 1"]], ["/usr/bin/perl", ["perl", "-eprint"]], ["/usr/bin/ruby", ["ruby", "-e", "puts 1"]],
        ["/usr/bin/python3", ["python3", "-c", "print(1)"]], ["/bin/bash", ["bash", "-c", "echo hi"]], ["/bin/bash", ["bash", "-ec", "echo hi"]],
      ] as Array<[string, string[]]>) hitFor(argv.join(" "), v3(p, argv, [prog(p)], o), false);
    });

    it(`at ${a}: a family word with no script and no code behind a wrapper, runner or dispatcher is a hit`, () => {
      for (const [p, argv] of [
        ["/usr/bin/env", ["env", "bash"]], ["/usr/bin/sudo", ["sudo", "python3"]], ["/usr/bin/script", ["script", "-q", "/dev/null", "bash"]],
        ["/usr/bin/timeout", ["timeout", "5", "node"]], ["/usr/bin/env", ["env", "LANG=C", "bash", "-eu"]], ["/usr/local/bin/npx", ["npx", "node"]],
      ] as Array<[string, string[]]>) hitFor(argv.join(" "), v3(p, argv, [prog(p)], o), true);
      hitFor("env node -e 1", v3("/usr/bin/env", ["env", "node", "-e", "1"], [prog("/usr/bin/env")], o), false);
      // the accepted cost, pinned: an interpreter's name as the last word behind a wrapper or runner
      hitFor("sudo apt install python3", v3("/usr/bin/sudo", ["sudo", "apt", "install", "python3"], [prog("/usr/bin/sudo")], o), true);
      hitFor("npm install node", v3("/usr/local/bin/npm", ["npm", "install", "node"], [prog("/usr/local/bin/npm")], o), true);
    });

    it(`at ${a}: sudo -h followed by a separate word is a hit; -hhost glued and a bare -h are read as before`, () => {
      for (const argv of [["sudo", "-h", "host", "bash", "x.sh"], ["sudo", "-nh", "host", "bash", "x.sh"]]) {
        hitFor(argv.join(" "), v3("/usr/bin/sudo", argv, [prog("/usr/bin/sudo"), file("argument", `${CWD}/x.sh`, "text")], o), true);
      }
      hitFor("sudo -h (help)", v3("/usr/bin/sudo", ["sudo", "-h"], [prog("/usr/bin/sudo")], o), false);
      hitFor("sudo -hhost bash x.sh", v3("/usr/bin/sudo", ["sudo", "-hhost", "bash", "x.sh"], [prog("/usr/bin/sudo"), file("argument", `${CWD}/x.sh`, "text")], o), false);
    });
  }
});

describe("inline code counts only when its code word is in argv, and any interpreter behind xargs is a hit (security review, round 5)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };
  const run = (argv: string[], o: { assurance: string }) => {
    const p = argv[0]!.startsWith("/") ? argv[0]! : `/usr/bin/${argv[0]!}`;
    return v3(p, argv, [prog(p)], o);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: R5-1: an inline option with no code word in argv reads stdin (node -p, --print, --print=…; and the other families)`, () => {
      for (const argv of [
        ["node", "-p"], ["node", "--print"], ["node", "-p", "--no-warnings"], ["node", "--print=x"], ["node", "--print="], ["node", "--eval="],
        ["node", "-e"], ["node", "-pe"], ["node", "--eval"], ["node", "-e", "--no-warnings"],
        ["env", "node", "-p"], ["npx", "node", "--print"],
        ["bash", "-c"], ["bash", "-ec"], ["dash", "-c"], ["python3", "-c"], ["python3", "-uc"], ["perl", "-e"], ["perl", "-we"], ["ruby", "-e"],
      ]) hitFor(argv.join(" "), run(argv, o), true);
      for (const argv of [["node", "-p", "1+1"], ["node", "-e", "1"], ["node", "--eval=1"], ["node", "-pe", "1"], ["bash", "-c", "echo hi"], ["python3", "-c", "print(1)"], ["python3", "-cprint(1)"], ["perl", "-e", "print 1"], ["perl", "-eprint"], ["ruby", "-e", "puts 1"], ["ruby", "-eputs"]]) {
        hitFor(argv.join(" "), run(argv, o), false);
      }
    });

    it(`at ${a}: R5-2 / R5-3: any interpreter family word behind xargs is a hit, whatever follows it`, () => {
      for (const argv of [
        ["xargs", "bash", "-c"], ["xargs", "-0", "bash", "-c"], ["timeout", "5", "xargs", "bash", "-c"], ["xargs", "node", "-e"], ["xargs", "perl", "-e"], ["xargs", "ruby", "-e"], ["xargs", "python3", "-c"],
        ["xargs", "-I{}", "bash", "-c", "{}"], ["xargs", "-I{}", "bash", "{}"], ["xargs", "-i", "bash", "{}"], ["xargs", "-J", "%", "bash", "%"], ["xargs", "--replace", "bash", "{}"],
        ["xargs", "bash"], ["xargs", "bash", "-e"], ["xargs", "env", "node"], ["xargs", "-a", "args.txt", "bash"], ["timeout", "5", "xargs", "python3"],
        ["xargs", "sh", "-c", "echo \"$@\"", "_"], ["xargs", "bash", "x.sh"],
      ]) hitFor(argv.join(" "), run(argv, o), true);
      hitFor("xargs rm (no interpreter)", run(["xargs", "rm"], o), false);
    });
  }
});

describe("an empty word is never a script or code, and an interpreter in a find exec clause is a hit (security review, round 6)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };
  const run = (argv: string[], o: { assurance: string }) => {
    const p = argv[0]!.startsWith("/") ? argv[0]! : `/usr/bin/${argv[0]!}`;
    return v3(p, argv, [prog(p)], o);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };

    it(`at ${a}: an empty script word or code word reads stdin or runs nothing reviewable`, () => {
      for (const argv of [
        ["node", "-p", ""], ["node", "--print", ""], ["node", "--no-warnings", "-p", ""], ["env", "node", "-p", ""], ["node", ""], ["perl", ""], ["ruby", ""],
        ["node", "-e", ""], ["node", "--eval", ""], ["bash", ""], ["bash", "-c", ""], ["bash", "-e", ""], ["python3", ""], ["python3", "-c", ""], ["perl", "-e", ""], ["ruby", "-e", ""],
        ["sudo", "bash", ""], ["npx", "node", ""],
      ]) hitFor(JSON.stringify(argv), run(argv, o), true);
      for (const argv of [["node", "-p", "1"], ["bash", "-c", "echo"], ["python3", "-c", "pass"], ["perl", "-e", "1"], ["ruby", "-e", "1"]]) hitFor(JSON.stringify(argv), run(argv, o), false);
    });

    it(`at ${a}: an interpreter word inside a find -exec, -execdir, -ok or -okdir clause is a hit`, () => {
      for (const argv of [
        ["find", ".", "-exec", "bash", "{}", ";"], ["find", ".", "-exec", "bash", "-c", "{}", ";"], ["find", ".", "-name", "*.sh", "-execdir", "sh", "{}", "+"],
        ["find", ".", "-ok", "python3", "{}", ";"], ["find", ".", "-okdir", "node", "{}", ";"], ["find", ".", "-exec", "/usr/bin/perl", "x.pl", "{}", ";"],
        ["timeout", "5", "find", ".", "-exec", "bash", "x.sh", "{}", ";"],
      ]) hitFor(argv.join(" "), run(argv, o), true);
      for (const argv of [["find", ".", "-name", "bash"], ["find", ".", "-exec", "grep", "-l", "x", "{}", ";"]]) {
        hitFor(argv.join(" "), run(argv, o), false);
      }
    });
  }
});

describe("a script operand that names stdin is no script (security review, round 7)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const hitFor = (what: string, input: DeviceTriggerInput, expected: boolean) => {
    const r = deviceTrigger(input);
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };
  const run = (argv: string[], o: { assurance: string }, extra: TriggerFile[] = []) => {
    const p = argv[0]!.startsWith("/") ? argv[0]! : `/usr/bin/${argv[0]!}`;
    return v3(p, argv, [prog(p), ...extra], o);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };
    it(`at ${a}: /dev/stdin, /dev/fd/0, /proc/self/fd/0 and the spellings the inline rule's stdin test accepts are hits, direct and behind wrappers or runners`, () => {
      for (const argv of [
        ["bash", "/dev/stdin"], ["node", "/dev/fd/0"], ["bash", "/proc/self/fd/0"], ["env", "python3", "/dev/stdin"],
        ["bash", "-eu", "/dev/stdin"], ["perl", "/dev/tty"], ["ruby", "/dev/fd/3"], ["bash", "/proc/123/fd/0"], ["bash", "/proc/thread-self/fd/0"],
        ["bash", "/dev//stdin"], ["bash", "/dev/./stdin"], ["bash", "/tmp/../dev/stdin"], ["bash", "/DEV/STDIN"], ["bash", "../../dev/stdin"], ["bash", "/dev/stdin/"],
        ["node", "--no-warnings", "/dev/stdin"], ["sudo", "bash", "/dev/stdin"], ["npx", "node", "/dev/fd/0"], ["timeout", "5", "ruby", "/dev/stdin"],
      ]) hitFor(argv.join(" "), run(argv, o), true);
      hitFor("bash ./stdin.sh", run(["bash", "./stdin.sh"], o, [file("argument", `${CWD}/./stdin.sh`, "text")]), false);
      hitFor("bash /dev/stdin.sh", run(["bash", "/dev/stdin.sh"], o, [file("argument", "/dev/stdin.sh", "text")]), false);
      hitFor("bash x.sh /dev/stdin (the script's argument)", run(["bash", "x.sh", "/dev/stdin"], o, [file("argument", `${CWD}/x.sh`, "text")]), false);
    });
  }
});

describe("a find exec clause ends at ; and at + only right after {} (security review, round 7)", () => {
  const prog = (p: string) => file("program", p, "binary", false);
  const hitFor = (what: string, argv: string[], o: { assurance: string }, expected: boolean) => {
    const r = deviceTrigger(v3("/usr/bin/find", argv, [prog("/usr/bin/find")], o));
    expect(r.reasons.includes("interpreter-option"), what).toBe(expected);
    if (expected) expect(r.unverified, what).toBe(true);
  };

  for (const a of ASSURANCES) {
    const o = { assurance: a };
    it(`at ${a}: a bare + inside the clause is an ordinary argument, so the interpreter after it is still in the clause`, () => {
      hitFor("find . -exec env -u + bash {} ;", ["find", ".", "-exec", "env", "-u", "+", "bash", "{}", ";"], o, true);
      hitFor("find . -exec env -u + bash -c '…' {} ;", ["find", ".", "-exec", "env", "-u", "+", "bash", "-c", "echo $1", "{}", ";"], o, true);
      hitFor("find . -exec env + bash x.sh {} ;", ["find", ".", "-exec", "env", "+", "bash", "x.sh", "{}", ";"], o, true);
      // `{} +` ends the clause: what follows is find's own expression, read by the other rules
      hitFor("find . -exec rm {} +", ["find", ".", "-exec", "rm", "{}", "+"], o, false);
      hitFor("find . -exec grep -l x {} + -name x.sh", ["find", ".", "-exec", "grep", "-l", "x", "{}", "+", "-name", "x.sh"], o, false);
      // pinned: `-name bash` after the clause is not in it, but a family word with nothing after it is a hit by the
      // stdin rule behind a wrapper (the accepted cost), so this is still a hit
      hitFor("find . -exec grep -l x {} + -name bash", ["find", ".", "-exec", "grep", "-l", "x", "{}", "+", "-name", "bash"], o, true);
    });
  }
});
