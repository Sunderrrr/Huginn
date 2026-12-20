import { AnimatePresence, motion } from "framer-motion";
import { createContext, useCallback, useContext, useState, type ReactNode } from "react";

type ToastKind = "ok" | "err" | "info";
interface Toast {
  id: number;
  kind: ToastKind;
  msg: string;
}

const ToastContext = createContext<(kind: ToastKind, msg: string) => void>(() => {});

const COLOR: Record<ToastKind, string> = {
  ok: "var(--signal)",
  err: "var(--blood)",
  info: "var(--steel)",
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const dismiss = useCallback((id: number) => {
    setToasts((t) => t.filter((x) => x.id !== id));
  }, []);

  const push = useCallback(
    (kind: ToastKind, msg: string) => {
      const id = Date.now() + Math.random();
      setToasts((t) => [...t, { id, kind, msg }]);
      if (kind !== "err") {
        setTimeout(() => dismiss(id), 4200);
      }
    },
    [dismiss],
  );

  return (
    <ToastContext.Provider value={push}>
      {children}
      <div
        role="region"
        aria-label="Notifications"
        style={{
          position: "fixed",
          bottom: 24,
          right: 24,
          zIndex: 1000,
          display: "flex",
          flexDirection: "column",
          gap: 10,
          maxWidth: 380,
        }}
      >
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              role={t.kind === "err" ? "alert" : "status"}
              aria-atomic="true"
              initial={{ opacity: 0, x: 40, scale: 0.96 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, x: 40, scale: 0.96 }}
              transition={{ type: "spring", stiffness: 400, damping: 30 }}
              className="panel"
              style={{
                padding: "12px 14px",
                borderLeft: `2px solid ${COLOR[t.kind]}`,
                display: "flex",
                gap: 10,
                alignItems: "center",
                boxShadow: "var(--shadow)",
              }}
            >
              <span aria-hidden style={{ color: COLOR[t.kind], fontFamily: "var(--font-display)" }}>
                {t.kind === "ok" ? "✓" : t.kind === "err" ? "✕" : "›"}
              </span>
              <span style={{ fontSize: 13 }}>{t.msg}</span>
              <button
                type="button"
                onClick={() => dismiss(t.id)}
                aria-label="Close notification"
                style={{
                  marginLeft: "auto",
                  background: "none",
                  border: "none",
                  color: "var(--dim)",
                  cursor: "pointer",
                  fontSize: 14,
                  lineHeight: 1,
                  padding: "0 2px",
                }}
              >
                ×
              </button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
