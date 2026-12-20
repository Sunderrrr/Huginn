import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ModeBadge, StateBadge, TagBadge, TaskStatusTag } from "./badges";

describe("StateBadge", () => {
  it("renders the state with the matching class", () => {
    const { container } = render(<StateBadge state="active" />);
    expect(screen.getByText("active")).toBeInTheDocument();
    expect(container.querySelector(".badge--active")).toBeTruthy();
  });

  it("renders revoked styling", () => {
    const { container } = render(<StateBadge state="revoked" />);
    expect(container.querySelector(".badge--revoked")).toBeTruthy();
  });
});

describe("ModeBadge", () => {
  it("flags unrestricted mode prominently", () => {
    const { container } = render(<ModeBadge mode="unrestricted" />);
    expect(screen.getByText(/unrestricted/i)).toBeInTheDocument();
    expect(container.querySelector(".badge--unrestricted")).toBeTruthy();
  });

  it("shows whitelist by default", () => {
    render(<ModeBadge mode="whitelist" />);
    expect(screen.getByText("whitelist")).toBeInTheDocument();
  });
});

describe("TaskStatusTag", () => {
  it("uppercases the status", () => {
    render(<TaskStatusTag status="succeeded" />);
    expect(screen.getByText("SUCCEEDED")).toBeInTheDocument();
  });
});

describe("TagBadge", () => {
  it("uses a default color when the tag color is not a hex color", () => {
    render(
      <TagBadge
        tag={{
          id: "t1",
          name: "prod",
          color: "red; background: url(https://evil.example)",
          created_at: "2026-01-01T00:00:00Z",
        }}
      />,
    );
    const badge = screen.getByText("prod").closest(".badge") as HTMLElement;
    expect(badge.style.color).toBe("rgb(70, 211, 154)");
    expect(badge.getAttribute("style")).not.toContain("evil");
  });

  it("accepts three-digit hex colors and expands the alpha suffix", () => {
    render(
      <TagBadge
        tag={{ id: "t1", name: "short", color: "#abc", created_at: "2026-01-01T00:00:00Z" }}
      />,
    );
    const badge = screen.getByText("short").closest(".badge") as HTMLElement;
    expect(badge.style.color).toBe("rgb(170, 187, 204)");
    expect(badge.style.backgroundColor).not.toBe("");
  });
});
