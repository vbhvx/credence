import { useEffect, useState, type ReactNode } from "react";
import { ago, api, ApiError, fmtTime } from "./api";

export interface Me {
  user: { id: string; email: string; name: string; isPlatformAdmin: boolean; emailVerified: boolean; mfaEnabled: boolean };
  orgs: { id: string; name: string; slug: string; plan: string; role: string }[];
  session: { id: string; orgId: string | null; role: string | null; expiresAt: string };
}

type Load<T> = { data: T | null; error: string | null; reload: () => void };

function useLoad<T>(path: string | null, deps: unknown[] = []): Load<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!path) return;
    let live = true;
    setError(null);
    api<T>(path)
      .then((d) => live && setData(d))
      .catch((e: ApiError) => live && setError(e.status === 403 ? "Your role cannot see this." : e.message));
    return () => {
      live = false;
    };
  }, [path, n, ...deps]); // eslint-disable-line react-hooks/exhaustive-deps
  return { data, error, reload: () => setN((x) => x + 1) };
}

function Page({ title, lead, actions, children }: { title: string; lead: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{title}</h1>
          <p className="muted">{lead}</p>
        </div>
        {actions}
      </header>
      {children}
    </>
  );
}

function State<T>({ l, empty, children }: { l: Load<T>; empty?: (d: T) => boolean; children: (d: T) => ReactNode }) {
  if (l.error) return <div className="notice notice--error" role="alert">{l.error}</div>;
  if (!l.data) return <div className="skeleton" aria-busy="true">Loading…</div>;
  if (empty?.(l.data)) return <div className="empty">Nothing here yet.</div>;
  return <>{children(l.data)}</>;
}

const Mono = ({ children }: { children: ReactNode }) => <code className="mono">{children}</code>;
const Chip = ({ tone, children }: { tone?: "ok" | "warn" | "bad" | "info" | "plain"; children: ReactNode }) => <span className={`chip chip--${tone ?? "plain"}`}>{children}</span>;

// ---------------------------------------------------------------------------------------------

export function OverviewPage({ orgId, me, go }: { orgId: string; me: Me; go: (p: string) => void }) {
  const org = useLoad<any>(`/v1/orgs/${orgId}`, [orgId]);
  const keys = useLoad<any>(`/v1/orgs/${orgId}/keys`, [orgId]);
  const usage = useLoad<any>(`/v1/orgs/${orgId}/usage`, [orgId]);
  const orgCounter = usage.data?.counters?.find((c: any) => c.subject === `org:${orgId}`);
  const limit = usage.data?.limits?.apiRequestsPerDay;
  return (
    <Page title={org.data?.name ?? "Overview"} lead={`You are ${org.data?.role ?? "…"} here. Signed in as ${me.user.email}.`}>
      <div className="stats">
        <button className="stat" onClick={() => go("gateway")}>
          <span>Gateway requests today</span>
          <b>{orgCounter?.used ?? 0}</b>
          <small>{limit === null ? "no daily limit" : `of ${limit?.toLocaleString?.() ?? "…"} on the ${usage.data?.plan ?? ""} plan`}</small>
          {limit ? <i className="meter"><i style={{ width: `${Math.min(100, ((orgCounter?.used ?? 0) / limit) * 100)}%` }} /></i> : null}
        </button>
        <button className="stat" onClick={() => go("keys")}>
          <span>Active API keys</span>
          <b>{keys.data ? keys.data.keys.filter((k: any) => k.status === "active").length : "…"}</b>
          <small>{keys.data ? `${keys.data.keys.filter((k: any) => k.status !== "active").length} revoked or expired` : keys.error ?? ""}</small>
        </button>
        <button className="stat" onClick={() => go("audit")}>
          <span>Denied at the gateway, 24h</span>
          <b>{usage.data ? usage.data.decisions24h.filter((d: any) => d.decision !== "proxied").reduce((a: number, d: any) => a + d.n, 0) : "…"}</b>
          <small>auth failures, rate limits and quota</small>
        </button>
      </div>
      <section className="panel">
        <h2>Your permissions in this organization</h2>
        <State l={org}>{(o) => <div className="chips">{o.permissions.map((p: string) => <Chip key={p}>{p}</Chip>)}</div>}</State>
      </section>
      <section className="panel">
        <h2>Recent gateway traffic</h2>
        <State l={usage} empty={(u) => !u.recent.length}>{(u) => <AccessTable rows={u.recent.slice(0, 8)} />}</State>
      </section>
    </Page>
  );
}

function AccessTable({ rows }: { rows: any[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>Request id</th><th>Route</th><th>Path</th><th>Auth</th><th>Decision</th><th>Status</th><th className="num">ms</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.request_id}>
              <td>{fmtTime(r.ts)}</td>
              <td><Mono>{r.request_id}</Mono></td>
              <td>{r.route_id}</td>
              <td><Mono>{r.method} {r.path}</Mono></td>
              <td>{r.auth}</td>
              <td><Chip tone={r.decision === "proxied" ? "ok" : r.decision.includes("quota") || r.decision === "rate_limited" ? "warn" : "bad"}>{r.decision}</Chip></td>
              <td>{r.status}</td>
              <td className="num">{Number(r.latency_ms).toFixed(1)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------

const ROLES = ["owner", "admin", "member", "viewer", "guest"];

export function MembersPage({ orgId, me }: { orgId: string; me: Me }) {
  const l = useLoad<any>(`/v1/orgs/${orgId}/members`, [orgId]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const myRole = me.orgs.find((o) => o.id === orgId)?.role;
  const canManage = myRole === "owner" || myRole === "admin";

  async function act(fn: () => Promise<unknown>, ok: string) {
    setMsg(null);
    try {
      await fn();
      setMsg({ tone: "ok", text: ok });
      l.reload();
    } catch (e) {
      const err = e as ApiError;
      setMsg({ tone: "error", text: err.code === "LAST_OWNER" ? "An organization must keep at least one owner." : err.status === 403 ? "Your role cannot grant or change that role." : err.message });
    }
  }

  return (
    <Page title="Members" lead="People in this organization and their roles. You can grant a role up to your own, never above it.">
      {canManage && (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); act(() => api(`/v1/orgs/${orgId}/members`, { method: "POST", body: { email, role } }), `Added ${email} as ${role}.`).then(() => setEmail("")); }}>
          <label>Email of an existing user<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          <label>Role<select value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></label>
          <button className="btn btn--primary">Add member</button>
        </form>
      )}
      {msg && <div className={`notice notice--${msg.tone}`} role="status">{msg.text}</div>}
      <State l={l}>
        {(d) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Joined</th><th /></tr></thead>
              <tbody>
                {d.members.map((m: any) => (
                  <tr key={m.user_id}>
                    <td><b>{m.name}</b>{m.user_id === me.user.id && <span className="muted"> (you)</span>}</td>
                    <td>{m.email}</td>
                    <td>
                      {canManage ? (
                        <select aria-label={`Role for ${m.name}`} value={m.role} onChange={(e) => act(() => api(`/v1/orgs/${orgId}/members/${m.user_id}`, { method: "PATCH", body: { role: e.target.value } }), `${m.name} is now ${e.target.value}.`)}>
                          {ROLES.map((r) => <option key={r}>{r}</option>)}
                        </select>
                      ) : <Chip>{m.role}</Chip>}
                    </td>
                    <td>{fmtTime(m.created_at)}</td>
                    <td className="right">{(canManage || m.user_id === me.user.id) && <button className="btn btn--ghost btn--sm" onClick={() => act(() => api(`/v1/orgs/${orgId}/members/${m.user_id}`, { method: "DELETE" }), `Removed ${m.name}.`)}>{m.user_id === me.user.id ? "Leave" : "Remove"}</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </State>
    </Page>
  );
}

// ---------------------------------------------------------------------------------------------

export function KeysPage({ orgId }: { orgId: string }) {
  const l = useLoad<any>(`/v1/orgs/${orgId}/keys`, [orgId]);
  const [form, setForm] = useState({ name: "", scopes: "echo:read", ratePerSec: "10", burst: "20", dailyQuota: "", expiresInDays: "90" });
  const [created, setCreated] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const body: Record<string, unknown> = {
        name: form.name,
        scopes: form.scopes.split(/[\s,]+/).filter(Boolean),
        ratePerSec: Number(form.ratePerSec),
        burst: Number(form.burst),
      };
      if (form.dailyQuota) body.dailyQuota = Number(form.dailyQuota);
      if (form.expiresInDays) body.expiresInDays = Number(form.expiresInDays);
      setCreated(await api(`/v1/orgs/${orgId}/keys`, { method: "POST", body }));
      setForm({ ...form, name: "" });
      l.reload();
    } catch (err) {
      const e2 = err as ApiError;
      setError(e2.status === 403 ? "Only owners and admins can create keys." : e2.code === "VALIDATION_FAILED" ? "Check the fields: scopes look like resource:action." : e2.message);
    }
  }

  async function revoke(id: string) {
    await api(`/v1/orgs/${orgId}/keys/${id}`, { method: "DELETE" }).catch((e: ApiError) => setError(e.message));
    l.reload();
  }

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value });
  return (
    <Page title="API keys" lead="Keys are stored as a public prefix and a SHA-256 hash of the secret. Revoking one fails the very next gateway request.">
      <form className="key-form panel" onSubmit={create}>
        <h2>Create a key</h2>
        <div className="grid-form">
          <label>Name<input required maxLength={100} value={form.name} onChange={set("name")} placeholder="payments-rail (staging)" /></label>
          <label>Scopes<input value={form.scopes} onChange={set("scopes")} /></label>
          <label>Rate per second<input type="number" min="0.1" step="0.1" value={form.ratePerSec} onChange={set("ratePerSec")} /></label>
          <label>Burst<input type="number" min="1" value={form.burst} onChange={set("burst")} /></label>
          <label>Daily quota<input type="number" min="0" value={form.dailyQuota} onChange={set("dailyQuota")} placeholder="org plan" /></label>
          <label>Expires in days<input type="number" min="1" max="365" value={form.expiresInDays} onChange={set("expiresInDays")} /></label>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="btn btn--primary">Create key</button>
      </form>
      {created && (
        <div className="secret" role="status">
          <div><b>{created.name}</b> created. Copy it now: it is shown once and only its hash is stored.</div>
          <Mono>{created.key}</Mono>
          <button className="btn btn--sm" onClick={() => navigator.clipboard?.writeText(created.key)}>Copy</button>
        </div>
      )}
      <State l={l} empty={(d) => !d.keys.length}>
        {(d) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Key</th><th>Scopes</th><th>Limits</th><th>Status</th><th>Last used</th><th>Expires</th><th /></tr></thead>
              <tbody>
                {d.keys.map((k: any) => (
                  <tr key={k.id} className={k.status !== "active" ? "dim" : ""}>
                    <td><b>{k.name}</b></td>
                    <td><Mono>{k.display}</Mono></td>
                    <td><div className="chips">{k.scopes.map((s: string) => <Chip key={s}>{s}</Chip>)}</div></td>
                    <td className="nowrap">{k.rate_per_sec}/s, burst {k.burst}{k.daily_quota !== null ? `, ${k.daily_quota}/day` : ""}</td>
                    <td><Chip tone={k.status === "active" ? "ok" : "bad"}>{k.status}</Chip></td>
                    <td>{ago(k.last_used_at)}</td>
                    <td>{k.expires_at ? fmtTime(k.expires_at) : "never"}</td>
                    <td className="right">{k.status === "active" && <button className="btn btn--danger btn--sm" onClick={() => revoke(k.id)}>Revoke</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </State>
    </Page>
  );
}

// ---------------------------------------------------------------------------------------------

export function SessionsPage({ onSignedOut }: { onSignedOut: () => void }) {
  const l = useLoad<any>("/v1/sessions");
  const audit = useLoad<any>("/v1/me/audit");
  async function revoke(id: string, current: boolean) {
    await api(`/v1/sessions/${id}`, { method: "DELETE" });
    if (current) onSignedOut();
    else l.reload();
  }
  async function all() {
    await api("/v1/auth/logout-all", { method: "POST" });
    onSignedOut();
  }
  return (
    <Page title="Sessions" lead="Every sign-in is a session with its own rotating refresh token. Revoking one stops its access token on the next request." actions={<button className="btn btn--danger" onClick={all}>Sign out everywhere</button>}>
      <State l={l}>
        {(d) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Session</th><th>Started</th><th>Last refresh</th><th>Client</th><th>Status</th><th /></tr></thead>
              <tbody>
                {d.sessions.map((s: any) => (
                  <tr key={s.id} className={s.active ? "" : "dim"}>
                    <td><Mono>{s.id.slice(0, 8)}</Mono>{s.current && <Chip tone="info">this browser</Chip>}</td>
                    <td>{fmtTime(s.created_at)}</td>
                    <td>{ago(s.last_used_at)}</td>
                    <td className="ua">{s.ip} · {(s.user_agent ?? "").replace(/\(.*?\)/g, "").slice(0, 40)}</td>
                    <td>{s.active ? <Chip tone="ok">active</Chip> : <Chip tone={s.revoke_reason === "refresh_reuse" ? "bad" : "plain"}>{s.revoke_reason ?? "expired"}</Chip>}</td>
                    <td className="right">{s.active && <button className="btn btn--ghost btn--sm" onClick={() => revoke(s.id, s.current)}>Revoke</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </State>
      <section className="panel">
        <h2>Your security events</h2>
        <State l={audit} empty={(a) => !a.entries.length}>
          {(a) => (
            <ul className="events">
              {a.entries.slice(0, 10).map((e: any) => (
                <li key={e.seq}><Mono>#{e.seq}</Mono><b>{e.action}</b><span className="muted">{e.ip}</span><span className="muted">{fmtTime(e.created_at)}</span></li>
              ))}
            </ul>
          )}
        </State>
      </section>
    </Page>
  );
}

// ---------------------------------------------------------------------------------------------

export function AuditPage({ orgId }: { orgId: string }) {
  const l = useLoad<any>(`/v1/orgs/${orgId}/audit?limit=100`, [orgId]);
  const [verify, setVerify] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  async function run() {
    setBusy(true);
    try {
      setVerify(await api(`/v1/orgs/${orgId}/audit/verify`));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Page title="Audit log" lead="Append-only and hash-chained: each entry's SHA-256 covers its fields and the previous hash. Verify recomputes the whole chain." actions={<button className="btn btn--primary" onClick={run} disabled={busy}>{busy ? "Verifying…" : "Verify chain"}</button>}>
      {verify && (
        verify.ok ? (
          <div className="notice notice--ok" role="status">Chain intact: {verify.length} entries, head <Mono>{verify.head.slice(0, 16)}…</Mono></div>
        ) : (
          <div className="notice notice--error" role="alert">Chain broken at seq {verify.brokenAtSeq}: {verify.reason.replace("_", " ")}. {verify.checked} entries before it are intact.</div>
        )
      )}
      <State l={l} empty={(d) => !d.entries.length}>
        {(d) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th className="num">Seq</th><th>Time</th><th>Action</th><th>Target</th><th>Request id</th><th>Hash</th></tr></thead>
              <tbody>
                {d.entries.map((e: any) => (
                  <tr key={e.seq}>
                    <td className="num">{e.seq}</td>
                    <td className="nowrap">{fmtTime(e.created_at)}</td>
                    <td><b>{e.action}</b>{Object.keys(e.metadata ?? {}).length ? <span className="meta">{Object.entries(e.metadata).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(" ") : v}`).join(" · ")}</span> : null}</td>
                    <td><Mono>{e.target ?? "–"}</Mono></td>
                    <td><Mono>{e.request_id}</Mono></td>
                    <td><Mono>{e.hash.slice(0, 12)}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </State>
    </Page>
  );
}

// ---------------------------------------------------------------------------------------------

export function GatewayPage({ orgId }: { orgId: string }) {
  const routes = useLoad<any>("/_portico/routes");
  const usage = useLoad<any>(`/v1/orgs/${orgId}/usage`, [orgId]);
  const keys = useLoad<any>(`/v1/orgs/${orgId}/keys`, [orgId]);
  const keyName = (subject: string) => keys.data?.keys.find((k: any) => `key:${k.id}` === subject)?.name ?? subject.slice(0, 16);
  return (
    <Page title="Gateway" lead="Portico routes, and this organization's usage. Counters are atomic rows in Postgres, so limits hold across gateway replicas.">
      <section className="panel">
        <h2>Routes</h2>
        {routes.error ? (
          <div className="notice">Open the console through Portico (port 8400) to see its route table.</div>
        ) : (
          <State l={routes}>
            {(d) => (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Id</th><th>Prefix</th><th>Upstream</th><th>Auth</th><th>Key scopes</th><th>JWT min role</th><th className="num">Timeout</th></tr></thead>
                  <tbody>
                    {d.routes.map((r: any) => (
                      <tr key={r.id}><td><b>{r.id}</b></td><td><Mono>{r.prefix}</Mono></td><td><Mono>{r.upstream}</Mono></td><td><Chip>{r.auth}</Chip></td><td>{r.scopes.join(", ") || "–"}</td><td>{r.minRole ?? "–"}</td><td className="num">{r.timeoutMs} ms</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </State>
        )}
      </section>
      <State l={usage}>
        {(u) => (
          <>
            <section className="panel">
              <h2>Daily counters</h2>
              <p className="muted">Plan {u.plan}: {u.limits.apiRequestsPerDay === null ? "no org limit" : `${u.limits.apiRequestsPerDay.toLocaleString()} requests a day`} (UTC).</p>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Day</th><th>Counter</th><th className="num">Used</th></tr></thead>
                  <tbody>
                    {u.counters.map((c: any) => (
                      <tr key={c.subject + c.period}><td>{String(c.period).slice(0, 10)}</td><td>{c.subject.startsWith("org:") ? <b>Whole organization</b> : keyName(c.subject)}</td><td className="num">{c.used.toLocaleString()}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <section className="panel">
              <h2>Decisions in the last 24 hours</h2>
              <div className="chips">{u.decisions24h.map((d: any) => <Chip key={d.decision} tone={d.decision === "proxied" ? "ok" : "warn"}>{d.decision}: {d.n}</Chip>)}</div>
            </section>
            <section className="panel">
              <h2>Access log</h2>
              {u.recent.length ? <AccessTable rows={u.recent.slice(0, 25)} /> : <div className="empty">No gateway traffic yet.</div>}
            </section>
          </>
        )}
      </State>
    </Page>
  );
}

// ---------------------------------------------------------------------------------------------

export function SigningKeysPage() {
  const l = useLoad<any>("/v1/admin/signing-keys");
  const [msg, setMsg] = useState<string | null>(null);
  async function rotate() {
    const r = await api("/v1/admin/signing-keys/rotate", { method: "POST" });
    setMsg(`New active key ${r.kid.slice(0, 10)}…; the previous key stays published until it is retired.`);
    l.reload();
  }
  async function retire(kid: string) {
    try {
      await api(`/v1/admin/signing-keys/${kid}/retire`, { method: "POST", body: {} });
      setMsg(`Retired ${kid.slice(0, 10)}…`);
    } catch (e) {
      setMsg((e as ApiError).message);
    }
    l.reload();
  }
  return (
    <Page title="Signing keys" lead="ES256 keys for access tokens. Rotation publishes the new key at once and keeps the old one in JWKS until every token it signed has expired." actions={<button className="btn btn--primary" onClick={rotate}>Rotate now</button>}>
      {msg && <div className="notice" role="status">{msg}</div>}
      <State l={l}>
        {(d) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Key id</th><th>Status</th><th>Created</th><th>Retiring since</th><th>Can retire from</th><th /></tr></thead>
              <tbody>
                {d.keys.map((k: any) => (
                  <tr key={k.kid} className={k.status === "retired" ? "dim" : ""}>
                    <td><Mono>{k.kid.slice(0, 22)}…</Mono></td>
                    <td><Chip tone={k.status === "active" ? "ok" : k.status === "retiring" ? "warn" : "plain"}>{k.status}</Chip></td>
                    <td>{fmtTime(k.createdAt)}</td>
                    <td>{fmtTime(k.retiringAt)}</td>
                    <td>{fmtTime(k.retireAllowedAt)}</td>
                    <td className="right">{k.status === "retiring" && <button className="btn btn--ghost btn--sm" onClick={() => retire(k.kid)}>Retire</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </State>
    </Page>
  );
}
