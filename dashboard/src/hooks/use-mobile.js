import { useSyncExternalStore } from "react";

const query = window.matchMedia("(max-width: 900px)");
function subscribe(notify) {
  query.addEventListener("change", notify);
  return () => query.removeEventListener("change", notify);
}
export function useIsMobile() {
  return useSyncExternalStore(
    subscribe,
    () => query.matches,
    () => false,
  );
}
