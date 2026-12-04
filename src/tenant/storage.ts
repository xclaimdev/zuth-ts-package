import { ZuthTenantError } from './errors';

/**
 * Where a sign-in transaction is stored. Browser apps should use sessionStorage.
 * Server-side tests and custom session stores pass their own implementation.
 * Values are untrusted on read and are bound to one tenant and client id.
 */
export interface TenantAuthStorage {
  get(key: string): string | null | Promise<string | null>;
  set(key: string, value: string): void | Promise<void>;
  remove(key: string): void | Promise<void>;
}

export function memoryStorage(): TenantAuthStorage & {
  snapshot(): Readonly<Record<string, string>>;
} {
  const data = new Map<string, string>();
  return {
    get: (key) => data.get(key) ?? null,
    set: (key, value) => {
      data.set(key, value);
    },
    remove: (key) => {
      data.delete(key);
    },
    snapshot: () => Object.fromEntries(data.entries()),
  };
}

export function browserSessionStorage(): TenantAuthStorage {
  if (typeof sessionStorage === 'undefined') {
    throw new ZuthTenantError(
      'storage_unavailable',
      'sessionStorage is not available. Pass storage explicitly.',
    );
  }
  return {
    get: (key) => sessionStorage.getItem(key),
    set: (key, value) => {
      sessionStorage.setItem(key, value);
    },
    remove: (key) => {
      sessionStorage.removeItem(key);
    },
  };
}

export function resolveStorage(storage?: TenantAuthStorage): TenantAuthStorage {
  if (storage) {
    return storage;
  }
  return browserSessionStorage();
}
