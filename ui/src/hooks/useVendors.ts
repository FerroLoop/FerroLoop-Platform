import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { HubApiClient, HubApiError, subscribeToTokenChanges } from "../api/client";
import { canonicalVendorId } from "../api/vendors";
import type { VendorCatalogResponse, VendorSummary } from "../types/api";

/**
 * Vendor list and vendor catalog hooks (#635). Nothing polls: a hook fetches when it mounts or
 * its vendor, Hub or principal changes, and only when the module cache has no fresh answer.
 *
 * Cache policy (module level, keyed by Hub base URL, principal and canonical vendor id, so
 * reopening a dialog does not fetch again at once):
 * - The principal is the session token the client sends (`HubApiClient.getPrincipalKey()`). A
 *   Peer gets a redacted catalog, so one principal never reads another's answers. A token
 *   change on any client (login, pairing, logout) drops every cached answer, and a mounted hook
 *   fetches again as the new principal.
 * - The vendor list is fresh for `VENDOR_LIST_TTL_MS` (5 minutes). It changes only when the Hub
 *   restarts.
 * - A catalog is fresh for `VENDOR_CATALOG_TTL_MS` (60 s), or until a provenance expires
 *   (`observed_at_ms + max_age_ms`), whichever comes first.
 * - A catalog that is `stale` or carries an `error` is fresh only for
 *   `STALE_VENDOR_CATALOG_TTL_MS` (5 s): the Hub refreshes it in the background, so the next
 *   open fetches again. The Hub marks every answer with an `error` as `stale`; an `error` with
 *   `stale: false` gets the same 5 s. The same 5 s is the floor for a provenance expiry, also
 *   for a provenance that has already expired, so a browser clock that is ahead of the Hub
 *   clock does not cause a fetch on every render.
 * - Concurrent plain loads of one key share one request. A forced load (`refresh()`,
 *   `reload()`) always starts its own request, and plain loads never join it: a Peer's refresh
 *   can end in 403, and a hook that only wanted the catalog must not inherit that error. A
 *   forced answer still goes into the cache. Errors are not cached, and a key whose requests
 *   all failed keeps no cache slot.
 * - When answers arrive out of order, the answer of the request that started last is kept.
 *
 * A `refresh()` or `reload()` kept from an earlier render does nothing once its hook has
 * unmounted or moved to another vendor, Hub or principal: it starts no request and updates no
 * state.
 */

export const VENDOR_LIST_TTL_MS = 5 * 60_000;
export const VENDOR_CATALOG_TTL_MS = 60_000;
export const STALE_VENDOR_CATALOG_TTL_MS = 5_000;

interface Slot<T> {
  entry: { data: T; expiresAt: number; seq: number } | null;
  /** The plain request in flight, which other plain loads join. */
  inflight: Promise<T> | null;
  /** Forced requests in flight. Nothing joins them; they keep the slot while they run. */
  forced: Set<Promise<T>>;
}

let requestSeq = 0;
const vendorLists = new Map<string, Slot<VendorSummary[]>>();
const catalogs = new Map<string, Slot<VendorCatalogResponse>>();

/** Forget every cached vendor answer. Runs on every session token change. */
export function clearVendorCaches(): void {
  vendorLists.clear();
  catalogs.clear();
}

subscribeToTokenChanges(clearVendorCaches);

/** How many cache slots exist (for tests). */
export function vendorCacheSize(): { lists: number; catalogs: number } {
  return { lists: vendorLists.size, catalogs: catalogs.size };
}

function freshData<T>(slot: Slot<T> | undefined): T | null {
  return slot?.entry && slot.entry.expiresAt > Date.now() ? slot.entry.data : null;
}

/**
 * Resolve a fresh answer: the cached one, the plain request in flight, or a new request.
 * `force` always starts a new request. Plain loads join only plain requests, never a forced one.
 */
function load<T>(
  map: Map<string, Slot<T>>,
  key: string,
  fetcher: () => Promise<T>,
  expiresAt: (data: T, fetchedAt: number) => number,
  force: boolean,
): Promise<T> {
  let slot = map.get(key);
  if (!force && slot) {
    const fresh = freshData(slot);
    if (fresh !== null) return Promise.resolve(fresh);
    if (slot.inflight) return slot.inflight;
  }
  if (!slot) {
    slot = { entry: null, inflight: null, forced: new Set() };
    map.set(key, slot);
  }
  const target = slot;
  const seq = ++requestSeq;
  // A fetcher that throws at once (a client without the method) is a failed request too.
  const request = Promise.resolve().then(fetcher).then((data) => {
    if (!target.entry || target.entry.seq < seq) {
      target.entry = { data, expiresAt: expiresAt(data, Date.now()), seq };
    }
    return target.entry.data;
  });
  if (force) target.forced.add(request);
  else target.inflight = request;
  const settle = () => {
    if (target.inflight === request) target.inflight = null;
    target.forced.delete(request);
    // A slot with no answer and nothing in flight is dropped, so failed probes leave nothing.
    if (!target.entry && !target.inflight && target.forced.size === 0 && map.get(key) === target) {
      map.delete(key);
    }
  };
  request.then(settle, settle);
  return request;
}

function catalogExpiresAt(catalog: VendorCatalogResponse, fetchedAt: number): number {
  const floor = fetchedAt + STALE_VENDOR_CATALOG_TTL_MS;
  if (catalog.stale || catalog.error) return floor;
  let at = fetchedAt + VENDOR_CATALOG_TTL_MS;
  for (const p of [catalog.models_source, catalog.permission_source]) {
    if (p.observed_at_ms !== null && p.max_age_ms !== null) {
      at = Math.min(at, Math.max(floor, p.observed_at_ms + p.max_age_ms));
    }
  }
  return at;
}

/** The principal `client` sends now; a token change re-renders the hook. */
function usePrincipal(client: HubApiClient): string {
  const read = useCallback(() => client.getPrincipalKey(), [client]);
  return useSyncExternalStore(subscribeToTokenChanges, read, read);
}

function listKey(client: HubApiClient, principal: string): string {
  return JSON.stringify([client.getBaseUrl(), principal]);
}

function catalogKey(client: HubApiClient, principal: string, vendorId: string): string {
  return JSON.stringify([client.getBaseUrl(), principal, vendorId]);
}

function describe(err: unknown, fallback: string): { error: string; errorStatus: number | null } {
  return {
    error: err instanceof Error && err.message ? err.message : fallback,
    errorStatus: err instanceof HubApiError ? err.status : null,
  };
}

interface LoadState<T> {
  key: string | null;
  data: T | null;
  loading: boolean;
  error: string | null;
  errorStatus: number | null;
}

/**
 * The vendors the Hub serves catalogs for, in the Hub's order. While `enabled` is false the hook
 * starts no request (a closed dialog); it still shows a fresh cached list. A consumer displaying
 * launch settings can revalidate on open so that it sees changes after a Hub restart.
 */
export function useVendors(
  apiClient?: HubApiClient,
  enabled = true,
  { refreshOnOpen = false }: { refreshOnOpen?: boolean } = {},
) {
  const client = useMemo(() => apiClient ?? new HubApiClient(), [apiClient]);
  const key = listKey(client, usePrincipal(client));
  const [state, setState] = useState<LoadState<VendorSummary[]>>(() => {
    const data = freshData(vendorLists.get(key));
    return { key, data, loading: data === null, error: null, errorStatus: null };
  });
  const session = useRef(0);
  // The key of the mounted effect; null after unmount.
  const activeKey = useRef<string | null>(null);

  const run = useCallback(
    (force: boolean) => {
      const current = ++session.current;
      const cached = freshData(vendorLists.get(key));
      if (!force && cached !== null) {
        setState({ key, data: cached, loading: false, error: null, errorStatus: null });
        return Promise.resolve();
      }
      setState((prev) => ({
        key,
        data: prev.key === key ? prev.data : null,
        loading: true,
        error: null,
        errorStatus: null,
      }));
      const expires = (_: VendorSummary[], at: number) => at + VENDOR_LIST_TTL_MS;
      return load(vendorLists, key, () => client.getVendors(), expires, force).then(
        (data) => {
          if (session.current === current) {
            setState({ key, data, loading: false, error: null, errorStatus: null });
          }
        },
        (err: unknown) => {
          if (session.current === current) {
            setState((prev) => ({
              ...prev,
              loading: false,
              ...describe(err, "Unable to load vendors"),
            }));
          }
        },
      );
    },
    [client, key],
  );

  // Mark the list as loading before paint so a reopened dialog cannot briefly show stale settings.
  useLayoutEffect(() => {
    if (!enabled) return;
    activeKey.current = key;
    void run(refreshOnOpen);
    return () => {
      ++session.current;
      activeKey.current = null;
    };
  }, [run, key, enabled, refreshOnOpen]);

  const reload = useCallback(
    (): Promise<void> => (activeKey.current === key ? run(true) : Promise.resolve()),
    [run, key],
  );
  const current = state.key === key;
  return {
    vendors: current ? (state.data ?? []) : [],
    loading: current ? state.loading : true,
    error: current ? state.error : null,
    errorStatus: current ? state.errorStatus : null,
    /** Fetch the list again, bypassing the cache. */
    reload,
  };
}

/**
 * One vendor's catalog. `vendorId` null means no vendor is chosen: the hook is idle.
 *
 * `catalog` stays on screen while a reload or a refresh runs, and when either fails.
 * `reload()` fetches the catalog again, bypassing the cache, as any principal may (a retry after
 * a failed load). `refresh()` asks the Hub to call the adapter now (`?refresh=1`). That is
 * Owner-only on the Hub, so a Peer's refresh ends in `error` with `errorStatus` 403; the catalog
 * it had stays.
 */
export function useVendorCatalog(vendorId: string | null, apiClient?: HubApiClient) {
  const client = useMemo(() => apiClient ?? new HubApiClient(), [apiClient]);
  const principal = usePrincipal(client);
  const id = vendorId === null ? null : canonicalVendorId(vendorId) || null;
  const key = id ? catalogKey(client, principal, id) : null;
  const [state, setState] = useState<LoadState<VendorCatalogResponse>>(() => {
    const slot = key ? catalogs.get(key) : undefined;
    const fresh = freshData(slot);
    return {
      key,
      data: fresh ?? slot?.entry?.data ?? null,
      loading: key !== null && fresh === null,
      error: null,
      errorStatus: null,
    };
  });
  const [refreshing, setRefreshing] = useState(false);
  const session = useRef(0);
  // The key of the mounted effect; null after unmount.
  const activeKey = useRef<string | null>(null);

  /** Load the catalog for `current` (a session); the answer is dropped once the session ends. */
  const fetchCatalog = useCallback(
    (current: number, force: boolean): Promise<void> => {
      if (!id || !key) return Promise.resolve();
      return load(catalogs, key, () => client.getVendorCatalog(id), catalogExpiresAt, force).then(
        (data) => {
          if (session.current === current) {
            setState({ key, data, loading: false, error: null, errorStatus: null });
          }
        },
        (err: unknown) => {
          if (session.current === current) {
            setState((prev) => ({
              ...prev,
              loading: false,
              ...describe(err, "Unable to load the vendor catalog"),
            }));
          }
        },
      );
    },
    [client, id, key],
  );

  useEffect(() => {
    const current = ++session.current;
    activeKey.current = key;
    const stop = () => {
      ++session.current;
      activeKey.current = null;
    };
    setRefreshing(false);
    if (!id || !key) {
      setState({ key: null, data: null, loading: false, error: null, errorStatus: null });
      return stop;
    }
    const slot = catalogs.get(key);
    const cached = freshData(slot);
    // An expired answer stays visible while the new one loads.
    setState({
      key,
      data: cached ?? slot?.entry?.data ?? null,
      loading: cached === null,
      error: null,
      errorStatus: null,
    });
    if (cached === null) void fetchCatalog(current, false);
    return stop;
  }, [fetchCatalog, id, key]);

  /** Fetch the catalog again, bypassing the cache. It ends a refresh this hook is running. */
  const reload = useCallback((): Promise<void> => {
    if (!id || !key || activeKey.current !== key) return Promise.resolve();
    const current = ++session.current;
    setRefreshing(false);
    setState((prev) => ({
      key,
      data: prev.key === key ? prev.data : null,
      loading: true,
      error: null,
      errorStatus: null,
    }));
    return fetchCatalog(current, true);
  }, [fetchCatalog, id, key]);

  // The refresh this hook is running, tagged with the session it belongs to.
  const running = useRef<{ session: number; promise: Promise<void> } | null>(null);

  /** A call while a refresh of the same vendor runs returns that refresh's promise. */
  const refresh = useCallback((): Promise<void> => {
    if (!id || !key || activeKey.current !== key) return Promise.resolve();
    const current = session.current;
    if (running.current && running.current.session === current) return running.current.promise;
    setRefreshing(true);
    setState((prev) => ({ ...prev, error: null, errorStatus: null }));
    const promise = load(
      catalogs,
      key,
      () => client.getVendorCatalog(id, { refresh: true }),
      catalogExpiresAt,
      true,
    )
      .then(
        (data) => {
          if (session.current === current) {
            setState({ key, data, loading: false, error: null, errorStatus: null });
          }
        },
        (err: unknown) => {
          if (session.current === current) {
            setState((prev) => ({ ...prev, ...describe(err, "Unable to refresh the vendor catalog") }));
          }
        },
      )
      .finally(() => {
        if (running.current?.promise === promise) running.current = null;
        if (session.current === current) setRefreshing(false);
      });
    running.current = { session: current, promise };
    return promise;
  }, [client, id, key]);

  const current = state.key === key;
  return {
    catalog: current ? state.data : null,
    loading: current ? state.loading : key !== null,
    refreshing,
    error: current ? state.error : null,
    errorStatus: current ? state.errorStatus : null,
    refresh,
    reload,
  };
}
