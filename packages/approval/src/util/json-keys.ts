// SPDX-License-Identifier: BUSL-1.1
/**
 * Duplicate-key detection for registry vars (CR#6). `JSON.parse` keeps the
 * last copy of a repeated key silently, so a shadowed registry entry would
 * never be reviewed. A copy of the vault Worker's `hasDuplicateKey`
 * (packages/vault/src/config/shared.ts): the approvals Worker may not import
 * from packages/vault (S22).
 */

/**
 * Whether valid JSON text `text` repeats a key inside any one object, at any
 * depth. Keys are compared decoded, so `"a"` and `"\u0061"` collide. Only
 * call it after `JSON.parse` accepted `text`, so the scan can trust its syntax
 * (on other text it still terminates; packages/vault/test/config/
 * duplicate-key-agreement.node.test.ts holds both copies to one corpus).
 */
export function hasDuplicateKey(text: string): boolean {
  type Frame = { keys: Set<string>; expectKey: boolean } | null;
  const stack: Frame[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      // an unterminated string (text JSON.parse refused): stop, and answer as a duplicate (fail closed)
      if (j >= text.length) return true;
      const top = stack[stack.length - 1];
      if (top && top.expectKey) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (c === "{") stack.push({ keys: new Set(), expectKey: true });
    else if (c === "[") stack.push(null);
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top) top.expectKey = true;
    }
    i++;
  }
  return false;
}
