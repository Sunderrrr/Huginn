/// <reference lib="es2022.object" />
import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, expireSessionFor, getToken } from "./client";

// Map a server hint to the query-key prefixes to invalidate (prefix match, so
// ["vm"] refreshes every ["vm", id]).
const INVALIDATE: Record<string, string[][]> = {
  tasks: [["audit"], ["vms"], ["vm"]],
  vms: [["vms"], ["vm"]],
};

const RECONNECT_BASE_MS = 1000;
const RECONNECT_MAX_MS = 15000;
const HEALTHY_CONNECTION_MS = 30_000;

/**
 * Subscribe to the hub's SSE stream and refresh the matching React Query caches
 * the instant something changes server-side (a worker reports a result, a VM
 * goes offline…), instead of waiting for the next poll.
 *
 * Uses fetch streaming (not EventSource) so the JWT travels in the
 * Authorization header — never in the URL or an access log. Reconnects with
 * backoff; the existing polling stays as a fallback if the stream drops.
 */
export function useLiveEvents(): void {
  const qc = useQueryClient();
  useEffect(() => {
    const controller = new AbortController();
    let stopped = false;

    const handle = (data: string) => {
      try {
        const { type } = JSON.parse(data) as { type?: string };
        const key = type ?? "";
        const keys = Object.hasOwn(INVALIDATE, key) ? INVALIDATE[key] : [];
        for (const prefix of keys) {
          qc.invalidateQueries({ queryKey: prefix });
        }
      } catch {
        /* ignore malformed events */
      }
    };

    async function run() {
      let backoff = RECONNECT_BASE_MS;
      while (!stopped) {
        let connectedAt = 0;
        try {
          const token = getToken();
          if (!token) return;
          const resp = await fetch(`${api.hubUrl}/api/events`, {
            headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" },
            signal: controller.signal,
          });
          if (resp.status === 401) {
            if (expireSessionFor(token)) return;
            continue;
          }
          if (!resp.ok || !resp.body) throw new Error(`sse ${resp.status}`);
          connectedAt = Date.now();

          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (!stopped) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            // SSE frames are separated by a blank line.
            let sep: number;
            while ((sep = buffer.indexOf("\n\n")) !== -1) {
              const frame = buffer.slice(0, sep);
              buffer = buffer.slice(sep + 2);
              for (const line of frame.split("\n")) {
                if (line.startsWith("data:")) handle(line.slice(5).trim());
              }
            }
          }
        } catch {
          if (stopped) return;
        }
        if (
          connectedAt > 0 &&
          Date.now() - connectedAt >= HEALTHY_CONNECTION_MS
        ) {
          backoff = RECONNECT_BASE_MS;
        }
        // Reconnect with jittered, capped exponential backoff.
        const delay = backoff + Math.random() * backoff * 0.2;
        await new Promise((r) => setTimeout(r, delay));
        backoff = Math.min(backoff * 2, RECONNECT_MAX_MS);
      }
    }

    void run();
    return () => {
      stopped = true;
      controller.abort();
    };
  }, [qc]);
}
