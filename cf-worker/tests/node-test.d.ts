declare module 'node:test' {
  export function describe(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
}

declare module 'node:crypto' {
  export const webcrypto: Crypto;
}

declare module 'node:assert/strict' {
  function assertFn(value: unknown, message?: string): asserts value;
  interface StrictAssert {
    (value: unknown, message?: string): asserts value;
    ok(value: unknown, message?: string): asserts value;
    equal<T>(actual: T, expected: T, message?: string): void;
    notEqual<T>(actual: T, expected: T, message?: string): void;
    deepEqual<T>(actual: T, expected: T, message?: string): void;
  }
  const strictAssert: StrictAssert;
  export default strictAssert;
}
