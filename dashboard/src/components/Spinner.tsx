interface SpinnerProps {
  label?: string;
  "aria-hidden"?: boolean;
}

export function Spinner({ label = "Loading", "aria-hidden": ariaHidden }: SpinnerProps) {
  if (ariaHidden) {
    return <span className="spin" aria-hidden="true" />;
  }
  return <span className="spin" role="status" aria-label={label} />;
}
