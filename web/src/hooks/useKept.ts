import { useCallback, useState, useSyncExternalStore, type Dispatch, type SetStateAction } from "react";

// Leaving a screen unmounts it, which used to throw away everything typed
// there. useKept is useState whose value outlives the screen. It lives in this
// module's memory ONLY - never localStorage - because some fields hold
// passwords, cookies and tokens; a page reload clears them all.
const values = new Map<string, unknown>();
const listeners = new Set<() => void>();
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

export function useKept<T>(key: string, initial: T | (() => T)): [T, Dispatch<SetStateAction<T>>] {
  // Not stored until the first change: a default taken from data that is
  // still loading must not stick.
  const [first] = useState(initial);
  const read = () => (values.has(key) ? (values.get(key) as T) : first);
  const value = useSyncExternalStore(subscribe, read);
  const set = useCallback((next: SetStateAction<T>) => {
    const cur = values.has(key) ? (values.get(key) as T) : first;
    values.set(key, typeof next === "function" ? (next as (p: T) => T)(cur) : next);
    listeners.forEach((l) => l());
  }, [key, first]);
  return [value, set];
}
