import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "./auth/AuthContext";
import { ToastProvider } from "./components/Toast";
import { App } from "./App";

const rawCss = readFileSync("src/index.css", "utf8");

type MotionConfigLike = {
  children?: ReactNode;
  reducedMotion?: "always" | "never" | "user";
};

const motionConfigProps = vi.hoisted(() => [] as MotionConfigLike[]);

vi.mock("framer-motion", async (importOriginal) => {
  const actual = await importOriginal<typeof import("framer-motion")>();
  return {
    ...actual,
    MotionConfig: (props: MotionConfigLike) => {
      motionConfigProps.push(props);
      return actual.MotionConfig(props);
    },
  };
});

describe("reduced motion", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("configures Framer Motion to respect the user preference", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              oidc_enabled: false,
              oidc_provider_name: "SSO",
              password_login_enabled: true,
              webauthn_enabled: false,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        ),
      ),
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/login"]}>
          <AuthProvider>
            <ToastProvider>
              <App />
            </ToastProvider>
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("button", { name: /authenticate/i })).toBeInTheDocument();
    expect(motionConfigProps.some((p) => p.reducedMotion === "user")).toBe(true);
  });

  it("disables CSS animations and transitions for reduced motion", () => {
    expect(rawCss).toMatch(/@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  });
});
