import { describe, expect, it } from "vitest";
import { DEFAULT_CATALOG } from "../shared/catalog";
import { type PolicyContext, analyze, createPolicyGate } from "../shared/policy";
import { extractHost, isAllowed, isValidAllowEntry } from "../shared/resources";
import { splitChain, tokenize } from "../shared/tokenize";

const ctx: PolicyContext = {
  projectId: "p",
  user: "u",
  allowedResources: ["example.com", "*.corp.test", "10.0.0.0/8", "localhost"],
  highImpact: ["\\bprod\\b"],
};
const gate = createPolicyGate(DEFAULT_CATALOG);
const v = (cmd: string, c: Partial<PolicyContext> = {}) => gate.validate(cmd, { ...ctx, ...c });

describe("tokenize", () => {
  it("splits words and honors quotes", () => {
    const r = tokenize(`curl -H "X-A: b c" 'x y' C:\\tmp\\a`);
    expect(r.tokens.map((t) => t.value)).toEqual(["curl", "-H", "X-A: b c", "x y", "C:\\tmp\\a"]);
    expect(r.operators).toEqual([]);
  });
  it("detects shell operators outside quotes only", () => {
    expect(tokenize("ping a && rm b").operators.map((o) => o.op)).toEqual(["&&"]);
    expect(tokenize(`echo "a | b"`).operators).toEqual([]);
    expect(tokenize("echo $(id)").operators.map((o) => o.op)).toEqual(["$("]);
  });
  it("flags unterminated quotes", () => {
    expect(tokenize(`ping "abc`).unterminated).toBe(true);
  });
});

describe("resources", () => {
  it("extracts hosts conservatively", () => {
    expect(extractHost("https://User:pw@API.Example.com:8443/x?y")).toBe("api.example.com");
    expect(extractHost("example.com:443/path")).toBe("example.com");
    expect(extractHost("10.1.2.3")).toBe("10.1.2.3");
    expect(extractHost("[::1]:80")).toBe("::1");
    expect(extractHost("*.example.com")).toBeNull();
    expect(extractHost("$HOST")).toBeNull();
    expect(extractHost("12345")).toBeNull();
  });
  it("matches exact, wildcard and CIDR entries", () => {
    expect(isAllowed("EXAMPLE.com.", ctx.allowedResources)).toBe(true);
    expect(isAllowed("a.corp.test", ctx.allowedResources)).toBe(true);
    expect(isAllowed("corp.test", ctx.allowedResources)).toBe(false);
    expect(isAllowed("10.200.3.4", ctx.allowedResources)).toBe(true);
    expect(isAllowed("11.0.0.1", ctx.allowedResources)).toBe(false);
    expect(isAllowed("evil-example.com", ctx.allowedResources)).toBe(false);
  });
  it("validates allow-list entries", () => {
    expect(isValidAllowEntry("*.x.io")).toBe(true);
    expect(isValidAllowEntry("10.0.0.0/33")).toBe(false);
    expect(isValidAllowEntry("not a host")).toBe(false);
  });
});

describe("chaining", () => {
  it("splits on &&, || and ; outside quotes, allowing a trailing ;", () => {
    expect(splitChain(`a && b "x;y" || c; d;`).map((s) => [s.op, s.text.trim()])).toEqual([
      [null, "a"],
      ["&&", 'b "x;y"'],
      ["||", "c"],
      [";", "d"],
    ]);
    expect(splitChain("a && b")[1]).toMatchObject({ start: 4, end: 6 });
  });

  it("allows a chain whose steps are all allowed and exposes the steps", () => {
    const a = analyze("ping example.com && whoami ; git status", ctx, DEFAULT_CATALOG);
    expect(a.decision).toEqual({ kind: "allow" });
    expect(a.steps.map((s) => [s.op, s.argv])).toEqual([
      [null, ["ping", "example.com"]],
      ["&&", ["whoami"]],
      [";", ["git", "status"]],
    ]);
  });

  it("denies the whole line if any step is denied, with full-line offsets", () => {
    const a = analyze("whoami && ping evil.test", ctx, DEFAULT_CATALOG);
    expect(a.decision).toEqual({ kind: "deny", reason: "step 2: resource not in allow-list: evil.test" });
    expect(a.resources[0]).toMatchObject({ start: 15, end: 24, inScope: false });
    expect(v("whoami && && hostname")).toMatchObject({ kind: "deny", reason: expect.stringContaining("empty command in chain") });
  });

  it("asks for one confirmation at the highest tier across steps", () => {
    expect(v("demo-deploy example.com && demo-purge example.com")).toMatchObject({ kind: "confirm", tier: 2, prompt: expect.stringContaining("step 2:") });
    expect(analyze("whoami; sudo hostname", ctx, DEFAULT_CATALOG)).toMatchObject({ elevated: true, decision: { kind: "confirm", tier: 3 } });
  });
});

describe("policy gate", () => {
  it("allows read-only commands on in-scope resources", () => {
    expect(v("ping -n 2 example.com")).toEqual({ kind: "allow" });
    expect(v("curl -s https://api.corp.test/v1")).toEqual({ kind: "allow" });
    expect(v("nslookup -type=MX example.com 10.0.0.53")).toEqual({ kind: "allow" });
    expect(v("git --no-pager log --oneline -n 5")).toEqual({ kind: "allow" });
  });
  it("denies unknown commands, subcommands and empty input", () => {
    expect(v("rm -rf /")).toMatchObject({ kind: "deny", reason: expect.stringContaining("unknown command") });
    expect(v("git frobnicate")).toMatchObject({ kind: "deny", reason: expect.stringContaining("unknown git subcommand") });
    expect(v("   ")).toMatchObject({ kind: "deny" });
  });
  it("still denies pipes, redirects, substitution and backgrounding", () => {
    expect(v("ping example.com | more")).toMatchObject({ kind: "deny", reason: expect.stringContaining('"|"') });
    expect(v("ping example.com > out.txt")).toMatchObject({ kind: "deny" });
    expect(v("ping $(whoami)")).toMatchObject({ kind: "deny" });
    expect(v("ping example.com &")).toMatchObject({ kind: "deny" });
  });
  it("denies out-of-scope resources, or flags them in flag mode", () => {
    expect(v("ping evil.test")).toMatchObject({ kind: "deny", reason: "resource not in allow-list: evil.test" });
    expect(v("ping evil.test", { scopeMode: "flag" })).toMatchObject({ kind: "confirm", tier: 2 });
    expect(v("curl -x evil-proxy.test:3128 https://example.com")).toMatchObject({ kind: "deny" });
  });
  it("requires confirmation when the resource is ambiguous", () => {
    expect(v("ping '*.example.com'")).toMatchObject({ kind: "confirm", tier: 2, prompt: expect.stringContaining("cannot determine") });
  });
  it("tiers confirmation by risk", () => {
    expect(v("curl -X POST https://example.com")).toMatchObject({ kind: "confirm", tier: 1 });
    expect(v("curl -XDELETE https://example.com/x")).toMatchObject({ kind: "confirm", tier: 2 });
    expect(v("git reset --hard")).toMatchObject({ kind: "confirm", tier: 2 });
    expect(v("demo-deploy example.com")).toMatchObject({ kind: "confirm", tier: 1 });
    expect(v("ipconfig /FlushDNS")).toMatchObject({ kind: "confirm", tier: 2 });
    expect(v("sudo ping example.com")).toMatchObject({ kind: "confirm", tier: 3 });
  });
  it("confirms unknown flags and project high-impact patterns", () => {
    expect(v("ping --weird example.com")).toMatchObject({ kind: "confirm", tier: 1 });
    expect(v("demo-scan prod.corp.test")).toMatchObject({ kind: "confirm", tier: 2, prompt: expect.stringContaining("high-impact") });
  });
  it("denies a flag missing its value", () => {
    expect(v("curl https://example.com -X")).toMatchObject({ kind: "deny", reason: "-X expects a value" });
  });
  it("is deterministic and reports resource spans", () => {
    const a = analyze("ping evil.test", ctx, DEFAULT_CATALOG);
    expect(a.resources).toEqual([{ raw: "evil.test", host: "evil.test", start: 5, end: 14, inScope: false }]);
    expect(analyze("ping evil.test", ctx, DEFAULT_CATALOG)).toEqual(a);
  });
});
