import { motion } from "framer-motion";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useApproveVm, useBulkRunAction, useSettings, useTags, useVms } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { AddVmModal } from "../components/AddVmModal";
import { ModeBadge, StateBadge, TagBadge } from "../components/badges";
import { useToast } from "../components/Toast";
import { Spinner } from "../components/Spinner";
import { timeAgo, shortId } from "../lib/format";
import { formatSystemLabel } from "../lib/system";
import { ACTION_CATALOG, type VM } from "../api/types";

function VersionCell({ vm, target }: { vm: VM; target?: string }) {
  if (!vm.worker_version) return <span className="muted">—</span>;
  const stale = target && vm.worker_version !== target;
  return (
    <span style={{ color: stale ? "var(--amber)" : "var(--dim)" }}>
      {vm.worker_version}
      {stale && <span className="muted" style={{ marginLeft: 6 }}>→ {target}</span>}
    </span>
  );
}

export function FleetPage() {
  const { data: allVms, isLoading, error: vmsError, refetch } = useVms();
  const { data: settings } = useSettings();
  const { data: tags } = useTags();
  const { user } = useAuth();
  const approve = useApproveVm();
  const bulkRun = useBulkRunAction();
  const toast = useToast();
  const navigate = useNavigate();
  const isAdmin = user?.role === "admin";
  const isOperator = user?.role === "operator";
  const canExecute = isAdmin || isOperator;

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkAction, setBulkAction] = useState("status");
  const [bulkParam, setBulkParam] = useState("");
  const [filterTags, setFilterTags] = useState<Set<string>>(new Set());
  const [addOpen, setAddOpen] = useState(false);
  const [refusals, setRefusals] = useState<{ name: string; reason: string }[]>([]);

  // Apply the tag filter client-side.
  const vms = (allVms ?? []).filter(
    (v) => filterTags.size === 0 || v.tags.some((t) => filterTags.has(t.id))
  );

  const spec = ACTION_CATALOG.find((a) => a.name === bulkAction);
  // Only VMs that can actually run actions are selectable.
  const selectableVms = vms.filter(
    (v) => v.state === "active" || v.state === "offline"
  );
  const selectableIds = new Set(selectableVms.map((v) => v.id));
  const visibleSelected = new Set([...selected].filter((id) => selectableIds.has(id)));
  const allSelected = selectableVms.length > 0 && visibleSelected.size === selectableVms.length;

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAll() {
    if (allSelected) setSelected(new Set());
    else setSelected(new Set(selectableVms.map((v) => v.id)));
  }

  async function onApprove(e: React.MouseEvent, id: string) {
    e.stopPropagation();
    try {
      await approve.mutateAsync(id);
      toast("ok", "VM approved · now active");
    } catch (e: unknown) {
      toast("err", e instanceof Error ? e.message : "approval failed");
    }
  }

  async function runBulk() {
    const ids = [...visibleSelected];
    const params = spec?.param && bulkParam ? { [spec.param.name]: bulkParam } : {};
    setRefusals([]);
    try {
      const results = await bulkRun.mutateAsync({ vm_ids: ids, action: bulkAction, params });
      const queued = results.filter((r) => r.status === "queued").length;
      const refused = results.filter((r) => r.status !== "queued");
      setRefusals(
        refused.map((r) => ({
          name: (allVms ?? []).find((v) => v.id === r.vm_id)?.name ?? r.vm_id,
          reason: r.error ?? r.status,
        })),
      );
      const message =
        refused.length > 0
          ? `Dispatched on ${queued} VM(s), ${refused.length} refused`
          : `Dispatched on ${queued} VM(s)`;
      toast(refused.length > 0 ? "info" : "ok", message);
      setSelected(new Set());
    } catch (e: unknown) {
      toast("err", e instanceof Error ? e.message : "bulk action failed");
    }
  }

  return (
    <div>
      <div className="spread" style={{ marginBottom: 20 }}>
        <div>
          <div className="eyebrow">inventory</div>
          <h1 className="display" style={{ fontSize: 28, letterSpacing: "0.08em" }}>
            Fleet
          </h1>
        </div>
        <div className="row" style={{ gap: 14 }}>
          <div className="muted tiny">target worker · {settings?.target_worker_version ?? "…"}</div>
          {isAdmin && (
            <button className="btn btn--primary btn--sm" onClick={() => setAddOpen(true)}>
              + Add VM
            </button>
          )}
        </div>
      </div>

      {isAdmin && <AddVmModal open={addOpen} onClose={() => setAddOpen(false)} />}

      {/* Tag filter */}
      {tags && tags.length > 0 && (
        <div
          role="group"
          aria-label="Filter by tags"
          className="row"
          style={{ gap: 8, flexWrap: "wrap", marginBottom: 14, alignItems: "center" }}
        >
          <span className="eyebrow">filter</span>
          {tags.map((t) => {
            const on = filterTags.has(t.id);
            return (
              <button
                key={t.id}
                type="button"
                aria-pressed={on}
                onClick={() =>
                  setFilterTags((prev) => {
                    const next = new Set(prev);
                    if (next.has(t.id)) next.delete(t.id);
                    else next.add(t.id);
                    return next;
                  })
                }
                style={{
                  background: "none", border: "none", padding: 0, cursor: "pointer",
                  opacity: filterTags.size === 0 || on ? 1 : 0.4,
                }}
              >
                <TagBadge tag={t} />
              </button>
            );
          })}
          {filterTags.size > 0 && (
            <button className="btn btn--ghost btn--sm" onClick={() => setFilterTags(new Set())}>
              Clear
            </button>
          )}
        </div>
      )}

      {/* Bulk action bar */}
      {canExecute && visibleSelected.size > 0 && (
        <motion.div
          className="panel"
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          style={{ padding: "12px 16px", marginBottom: 14 }}
        >
          <div className="row" style={{ gap: 12, flexWrap: "wrap", alignItems: "center" }}>
            <span className="display" style={{ fontSize: 13, letterSpacing: "0.08em" }}>
              {visibleSelected.size} selected
            </span>
            <select
              className="field"
              style={{ maxWidth: 200 }}
              aria-label="Bulk action"
              value={bulkAction}
              onChange={(e) => {
                setBulkAction(e.target.value);
                setBulkParam("");
              }}
            >
              {ACTION_CATALOG.map((a) => (
                <option key={a.name} value={a.name}>{a.label}</option>
              ))}
            </select>
            {spec?.param && (
              <input
                className="field"
                style={{ maxWidth: 180 }}
                aria-label={spec.param.name}
                placeholder={spec.param.placeholder}
                value={bulkParam}
                onChange={(e) => setBulkParam(e.target.value)}
              />
            )}
            <button
              className="btn btn--primary"
              onClick={runBulk}
              disabled={bulkRun.isPending}
              aria-busy={bulkRun.isPending}
              aria-label={`Run on ${visibleSelected.size} ›`}
            >
              {bulkRun.isPending ? <Spinner aria-hidden /> : `Run on ${visibleSelected.size} ›`}
            </button>
            <button className="btn btn--ghost btn--sm" onClick={() => setSelected(new Set())}>
              Clear
            </button>
          </div>
        </motion.div>
      )}

      {refusals.length > 0 && (
        <div
          role="alert"
          className="panel"
          style={{ padding: "12px 16px", marginBottom: 14, borderLeft: "2px solid var(--blood)" }}
        >
          <div className="spread" style={{ gap: 12, alignItems: "start" }}>
            <div>
              <div className="display" style={{ fontSize: 13, letterSpacing: "0.08em", marginBottom: 6 }}>
                Refused by the hub
              </div>
              <div className="stack" style={{ gap: 4 }}>
                {refusals.map((r, i) => (
                  <div key={`${r.name}-${i}`} className="tiny">
                    <strong>{r.name}</strong>: {r.reason}
                  </div>
                ))}
              </div>
            </div>
            <button className="btn btn--ghost btn--sm" onClick={() => setRefusals([])}>
              Dismiss
            </button>
          </div>
        </div>
      )}

      <motion.div
        className="panel panel--bracket"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
        style={{ overflow: "hidden" }}
      >
        <div style={{ overflowX: "auto" }}>
        <table className="tbl" aria-label="Fleet nodes">
          <thead>
            <tr>
              {canExecute && (
                <th style={{ width: 36 }}>
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={toggleAll}
                    aria-label="select all"
                  />
                </th>
              )}
              <th>Node</th>
              <th>System</th>
              <th>State</th>
              <th>Mode</th>
              <th>Tags</th>
              <th>Worker</th>
              <th>Heartbeat</th>
              <th style={{ textAlign: "right" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {vms.map((vm, i) => {
              const selectable = vm.state === "active" || vm.state === "offline";
              return (
                <motion.tr
                  key={vm.id}
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ delay: Math.min(i * 0.03, 0.4) }}
                  onClick={() => navigate(`/vm/${vm.id}`)}
                >
                  {canExecute && (
                    <td onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={selectable && visibleSelected.has(vm.id)}
                        disabled={!selectable}
                        onChange={() => toggle(vm.id)}
                        aria-label={`select ${vm.name}`}
                      />
                    </td>
                  )}
                  <td>
                    <div style={{ fontFamily: "var(--font-display)", letterSpacing: "0.04em" }}>
                      <Link
                        to={`/vm/${vm.id}`}
                        onClick={(e) => e.stopPropagation()}
                        style={{ color: "inherit" }}
                      >
                        {vm.name}
                      </Link>
                    </div>
                    <div className="muted tiny">
                      {vm.ip_address ?? "no ip"} · {vm.arch} · {shortId(vm.id)}
                    </div>
                  </td>
                  <td className="muted" title={vm.system ?? undefined} style={{ whiteSpace: "nowrap" }}>
                    {formatSystemLabel(vm.os, vm.system)}
                  </td>
                  <td>
                    <StateBadge state={vm.state} />
                  </td>
                  <td>
                    <ModeBadge mode={vm.exec_mode} />
                  </td>
                  <td>
                    {vm.tags.length > 0 ? (
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        {vm.tags.map((t) => <TagBadge key={t.id} tag={t} />)}
                      </div>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td>
                    <VersionCell vm={vm} target={settings?.target_worker_version} />
                  </td>
                  <td className="muted">{timeAgo(vm.last_heartbeat_at)}</td>
                  <td style={{ textAlign: "right" }}>
                    {vm.state === "pending" && isAdmin ? (
                      <button
                        className="btn btn--primary btn--sm"
                        disabled={approve.isPending}
                        aria-busy={approve.isPending && approve.variables === vm.id}
                        aria-label="Approve"
                        onClick={(e) => onApprove(e, vm.id)}
                      >
                        {approve.isPending && approve.variables === vm.id ? <Spinner aria-hidden /> : "Approve"}
                      </button>
                    ) : (
                      <span className="muted">›</span>
                    )}
                  </td>
                </motion.tr>
              );
            })}
          </tbody>
        </table>
        </div>

        {isLoading && (
          <div style={{ padding: 40, textAlign: "center" }}>
            <Spinner />
          </div>
        )}
        {!isLoading && vmsError && (
          <div role="alert" style={{ padding: 48, textAlign: "center", color: "var(--blood)" }}>
            <div className="display" style={{ fontSize: 18, marginBottom: 6 }}>
              Could not load nodes
            </div>
            <div className="tiny">
              {vmsError instanceof Error ? vmsError.message : "request failed"}
            </div>
            <button
              className="btn btn--sm"
              style={{ marginTop: 14 }}
              onClick={() => void refetch()}
            >
              Retry
            </button>
          </div>
        )}
        {!isLoading && !vmsError && vms.length === 0 && (allVms ?? []).length > 0 && (
          <div style={{ padding: 48, textAlign: "center" }} className="muted">
            <div className="display" style={{ fontSize: 18, marginBottom: 6 }}>
              No nodes match the selected tags
            </div>
            <div className="tiny">Clear the tag filter to see the other nodes.</div>
          </div>
        )}
        {!isLoading && !vmsError && allVms?.length === 0 && (
          <div style={{ padding: 48, textAlign: "center" }} className="muted">
            <div className="display" style={{ fontSize: 18, marginBottom: 6 }}>
              No nodes enrolled
            </div>
            <div className="tiny">
              Generate an enrollment token and run the installer on a VM.
            </div>
          </div>
        )}
      </motion.div>
    </div>
  );
}
