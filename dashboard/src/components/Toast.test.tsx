import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToastProvider, useToast } from "./Toast";

function Harness() {
  const toast = useToast();
  return (
    <>
      <button onClick={() => toast("err", "boom")}>push error</button>
      <button onClick={() => toast("ok", "saved")}>push ok</button>
    </>
  );
}

function renderToasts() {
  return render(
    <ToastProvider>
      <Harness />
    </ToastProvider>,
  );
}

describe("ToastProvider", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("announces errors in an alert and keeps a named region without a live attribute", () => {
    renderToasts();
    fireEvent.click(screen.getByRole("button", { name: "push error" }));

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("boom");
    expect(alert).toHaveAttribute("aria-atomic", "true");
    const region = screen.getByRole("region", { name: /notifications/i });
    expect(region).not.toHaveAttribute("aria-live");
  });

  it("keeps errors until dismissed and offers a close button", async () => {
    vi.useFakeTimers();
    renderToasts();
    fireEvent.click(screen.getByRole("button", { name: "push error" }));

    act(() => {
      vi.advanceTimersByTime(10000);
    });
    expect(screen.getByRole("alert")).toHaveTextContent("boom");

    vi.useRealTimers();
    fireEvent.click(screen.getByRole("button", { name: /close/i }));
    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
  });

  it("auto-dismisses non-error toasts", async () => {
    vi.useFakeTimers();
    renderToasts();
    fireEvent.click(screen.getByRole("button", { name: "push ok" }));
    expect(screen.getByRole("status")).toHaveTextContent("saved");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(4199);
    });
    expect(screen.getByText("saved")).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(screen.queryByText("saved")).not.toBeInTheDocument();
    expect(vi.isFakeTimers()).toBe(true);
  });
});
