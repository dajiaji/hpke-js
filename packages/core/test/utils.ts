import { dirname, fromFileUrl, join } from "@std/path";

import { isDeno, loadSubtleCrypto } from "@hpke/common";

export function getPath(name: string): string {
  const currentPath = dirname(fromFileUrl(import.meta.url));
  if (isDeno()) {
    return join(currentPath, name);
  }
  return join(currentPath, "../../", name);
}

/**
 * Checks whether the Web Cryptography API of the current runtime supports
 * ChaCha20-Poly1305.
 */
export async function isChacha20Poly1305Supported(): Promise<boolean> {
  try {
    const api = await loadSubtleCrypto();
    await api.importKey(
      "raw-secret" as "raw",
      new Uint8Array(32),
      { name: "ChaCha20-Poly1305" },
      false,
      ["encrypt", "decrypt"],
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Calls `fn` the given number of microtasks after the first `importKey()` of
 * the Web Cryptography API from now on gets fulfilled, that is, around the
 * time when the caller of the `importKey()` is resumed.
 *
 * @returns The result of `fn` and a function to restore the original
 * `importKey()`.
 */
export async function onFirstImportKey<T>(
  fn: () => Promise<T>,
  ticks: number,
): Promise<{ result: Promise<T>; restore: () => void }> {
  const api = await loadSubtleCrypto() as unknown as Record<
    string,
    (...args: unknown[]) => Promise<unknown>
  >;
  const original = api.importKey;
  let called = false;
  const result = new Promise<T>((resolve) => {
    api.importKey = (...args: unknown[]) => {
      const key = original.apply(api, args);
      if (!called) {
        called = true;
        let p: Promise<unknown> = key;
        for (let i = 0; i < ticks; i++) {
          p = p.then(() => {});
        }
        p.then(() => resolve(fn()));
      }
      return key;
    };
  });
  return {
    result,
    restore: () => {
      delete (api as Record<string, unknown>).importKey;
    },
  };
}
