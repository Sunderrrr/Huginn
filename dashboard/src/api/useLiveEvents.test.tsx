import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getToken, setToken } from "./client";
import { useLiveEvents } from "./useLiveEvents";

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

function closedStreamResponse(): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  });
}

const flush = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};

let fakeLocation: { href: string };

describe("useLiveEvents", () => {
  beforeEach(() => {
    setToken("test-token");
    fakeLocation = { href: "" };
    vi.stubGlobal("location", fakeLocation);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("stops and returns to login on 401", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("", { status: 401 }));
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useLiveEvents(), { wrapper });

    await waitFor(() => expect(getToken()).toBeNull());
    expect(fakeLocation.href).toBe("/login");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    unmount();
  });

  it("keeps a newer token when the stream 401s for an older token", async () => {
    setToken("old-token");
    let resolveFirst!: (response: Response) => void;
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise<Response>((resolve) => {
            resolveFirst = resolve;
          }),
      )
      .mockImplementation(() => Promise.resolve(closedStreamResponse()));
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useLiveEvents(), { wrapper });

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(fetchMock.mock.calls[0][1].headers).toMatchObject({
      Authorization: "Bearer old-token",
    });

    setToken("new-token");
    resolveFirst(new Response("", { status: 401 }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(getToken()).toBe("new-token");
    expect(fetchMock.mock.calls[1][1].headers).toMatchObject({
      Authorization: "Bearer new-token",
    });
    expect(fakeLocation.href).toBe("");
    unmount();
  });

  it("backs off when the stream closes right away", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0);
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(closedStreamResponse()));
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useLiveEvents(), { wrapper });

    await act(async () => {
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(999);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // The second connection closed immediately too, so the delay doubles
    // instead of being reset to one second.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
    unmount();
  });

  it("adds jitter to the reconnect delay", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(closedStreamResponse()));
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useLiveEvents(), { wrapper });

    await act(async () => {
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    unmount();
  });

  it("resets the delay only after 30 seconds of connection", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0);
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        controller = c;
      },
    });
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(() =>
        Promise.resolve(
          new Response(stream, {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          }),
        ),
      )
      .mockImplementation(() => Promise.resolve(closedStreamResponse()));
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useLiveEvents(), { wrapper });

    await act(async () => {
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30000);
    });
    await act(async () => {
      controller.close();
      await flush();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(999);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
      await flush();
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    unmount();
  });
});
