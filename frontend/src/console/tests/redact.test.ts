import { describe, expect, it } from "vitest";
import { redact } from "../shared/redact";

describe("redact (inline secret masking)", () => {
  it("masks Authorization header value, keeping the scheme", () => {
    const out = redact("curl -H 'Authorization: Bearer SECRET123' https://x"); // gitleaks:allow
    expect(out).not.toContain("SECRET123");
    expect(out).toContain("Bearer ***");
  });

  it("masks curl -u credentials, keeping the username", () => {
    const out = redact("curl -u admin:hunter2 https://target"); // gitleaks:allow
    expect(out).not.toContain("hunter2");
    expect(out).toContain("admin:***");
    expect(out).toContain("https://target");
  });

  it("does not treat -u <url> as credentials", () => {
    // Regression: scheme:// must not be read as user:pass.
    const cmd = 'sqlmap -u "http://target.example.com/x?id=1"';
    expect(redact(cmd)).toBe(cmd);
  });

  it("does not swallow the URL after an unquoted auth header", () => {
    // Regression: greedy value used to eat the trailing target argument.
    const out = redact("curl -H Authorization: Bearer tok https://target"); // gitleaks:allow
    expect(out).toContain("Bearer ***");
    expect(out).toContain("https://target");
    expect(out.split("https://")[0]).not.toContain("tok");
  });

  it("masks every pair in a quoted Cookie header", () => {
    const out = redact("curl -H 'Cookie: session=abc; csrf=xyz' https://target");
    expect(out).not.toContain("abc");
    expect(out).not.toContain("xyz");
    expect(out).toContain("Cookie: ***");
    expect(out).toContain("https://target");
  });

  it("does not swallow the URL after an unquoted Cookie header", () => {
    // Regression: a bare cookie must stop at whitespace, not eat the trailing URL.
    const out = redact("curl -H Cookie:sid=1 https://target.example.com");
    expect(out).not.toContain("sid=1");
    expect(out).toContain("Cookie:***");
    expect(out).toContain("https://target.example.com");
  });

  it("masks URL credentials and query-string tokens", () => {
    const out = redact("curl 'https://user:tok@host/api?token=abc'"); // gitleaks:allow
    expect(out).toContain("user:***@");
    expect(out).toContain("token=***");
  });

  it("masks a sensitive header rendered as a quoted dict/JSON key", () => {
    // A provider error that stringifies the request headers: the quote before the colon
    // defeats the raw-header rule, so the quoted form needs its own rule.
    for (const raw of [
      "{'x-goog-api-key': 'AIzaSyFAKE123'}", // gitleaks:allow
      '{"x-goog-api-key": "AIzaSyFAKE123"}', // gitleaks:allow
      '"authorization": "Bearer AIzaSyFAKE123"', // gitleaks:allow
    ]) {
      const out = redact(raw);
      expect(out).not.toContain("AIzaSyFAKE123");
      expect(out).toContain("***");
    }
  });

  it("leaves a benign command untouched", () => {
    const cmd = "nmap -sV -p 1-1000 10.0.0.1";
    expect(redact(cmd)).toBe(cmd);
  });
});
