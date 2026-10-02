import { describe, expect, it } from "vitest";

import { applyCompletion, completePaths } from "../completion/completion";
import type { CompletionTarget } from "../completion/completion";

// A minimal "argument"-position target with a truthy command spec (no resourceArgs), which is
// what completePaths' guards require. The spec shape is irrelevant to the path logic under test.
function argTarget(prefix: string, start: number): CompletionTarget {
  return { start, end: start + prefix.length, prefix, position: "argument", command: {} as never };
}

describe("completePaths", () => {
  it("rebuilds the full path from the prefix and marks directories with a trailing slash", async () => {
    const target = argTarget("/usr/share/wordli", 4);
    const items = await completePaths(target, async () => [
      { name: "wordlists", dir: true },
      { name: "wireshark", dir: false },
    ]);
    // Not the bare basenames — the directory portion of the prefix is preserved.
    expect(items.map((i) => i.value)).toEqual(["/usr/share/wordlists/", "/usr/share/wireshark"]);
  });

  it("directory completion keeps the token open so the operator can descend", async () => {
    const input = "cat /usr/share/wordli";
    const target = argTarget("/usr/share/wordli", 4);
    const [dirItem] = await completePaths(target, async () => [{ name: "wordlists", dir: true }]);
    const { value, cursor } = applyCompletion(input, target, dirItem);
    expect(value).toBe("cat /usr/share/wordlists/");   // full path, not "cat wordlists"
    expect(value.endsWith(" ")).toBe(false);           // no separating space — argument stays open
    expect(cursor).toBe(value.length);                 // cursor ready for the next segment
  });

  it("a prefix with no directory portion completes to a bare basename", async () => {
    const target = argTarget("word", 4);
    const items = await completePaths(target, async () => [{ name: "wordlists", dir: true }]);
    expect(items[0].value).toBe("wordlists/");
  });

  it("a directory whose name has a space still stays open after quoting", async () => {
    const input = "cat src/my";
    const target = argTarget("src/my", 4);
    const [dirItem] = await completePaths(target, async () => [{ name: "my dir", dir: true }]);
    expect(dirItem.value).toBe("src/my dir/");          // full path, trailing slash
    const { value } = applyCompletion(input, target, dirItem);
    expect(value).toBe('cat "src/my dir/"');            // quoted, but still open
    expect(value.endsWith(" ")).toBe(false);            // no terminating space
  });
});
