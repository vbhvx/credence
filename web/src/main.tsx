import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, refreshSession, setAccess, ApiError } from "./api";
import { AuditPage, GatewayPage, KeysPage, MembersPage, OverviewPage, SessionsPage, SigningKeysPage, type Me } from "./pages";
import "./app.css";

const ROUTES = [
  { path: "", label: "Overview" },
  { path: "members", label: "Members" },
  { path: "keys", label: "API keys" },
  { path: "sessions", label: "Sessions" },
  { path: "audit", label: "Audit log" },
  { path: "gateway", label: "Gateway" },
  { path: "signing-keys", label: "Signing keys", admin: true },
] as const;

function currentRoute(): string {
  return location.pathname.replace(/^\/console\/?/, "").replace(/\/$/, "");
}

function SignIn({ onDone }: { onDone: () => void }) {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = mode === "login" ? { email, password, useCookie: true } : { email, password, name, useCookie: true };
      const r = await api(`/v1/auth/${mode}`, { method: "POST", body });
      setAccess(r.accessToken);
      onDone();
    } catch (err) {
      const e2 = err as ApiError;
      setError(e2.code === "VALIDATION_FAILED" ? "Check the fields: passwords need 12 characters or more." : e2.code === "RATE_LIMITED" ? "Too many attempts. Wait a minute and try again." : mode === "login" ? "Email or password is wrong." : e2.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth">
      <div className="auth__card">
        <a className="brand" href="/"><span className="brand__mark" aria-hidden="true" />Credence</a>
        <h1>{mode === "login" ? "Sign in to the console" : "Create an account"}</h1>
        <p className="muted">Demo data only. Passwords are hashed with Argon2id; the refresh token stays in an HttpOnly cookie.</p>
        <form onSubmit={submit} className="form">
          {mode === "signup" && (
            <label>Name<input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} autoComplete="name" /></label>
          )}
          <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" /></label>
          <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={mode === "signup" ? 12 : 1} autoComplete={mode === "login" ? "current-password" : "new-password"} /></label>
          {error && <p className="error" role="alert">{error}</p>}
          <button className="btn btn--primary" disabled={busy}>{busy ? "Working…" : mode === "login" ? "Sign in" : "Create account"}</button>
        </form>
        <button className="link" onClick={() => setMode(mode === "login" ? "signup" : "login")}>
          {mode === "login" ? "No account? Create one" : "Have an account? Sign in"}
        </button>
      </div>
    </div>
  );
}

function App() {
  const [state, setState] = useState<"loading" | "out" | "in">("loading");
  const [me, setMe] = useState<Me | null>(null);
  const [route, setRoute] = useState(currentRoute());

  const loadMe = useCallback(async () => {
    try {
      setMe(await api<Me>("/v1/me"));
      setState("in");
    } catch {
      setState("out");
    }
  }, []);

  useEffect(() => {
    refreshSession().then((ok) => (ok ? loadMe() : setState("out")));
    const onPop = () => setRoute(currentRoute());
    addEventListener("popstate", onPop);
    return () => removeEventListener("popstate", onPop);
  }, [loadMe]);

  function go(path: string) {
    history.pushState(null, "", `/console/${path}`);
    setRoute(path);
  }

  async function switchOrg(orgId: string) {
    const r = await api("/v1/auth/switch-org", { method: "POST", body: { orgId } });
    setAccess(r.accessToken);
    await loadMe();
  }

  async function logout() {
    await api("/v1/auth/logout", { method: "POST" }).catch(() => undefined);
    setAccess(null);
    setMe(null);
    setState("out");
  }

  if (state === "loading") return <div className="boot">Loading…</div>;
  if (state === "out" || !me) return <SignIn onDone={loadMe} />;

  const orgId = me.session.orgId;
  const org = me.orgs.find((o) => o.id === orgId) ?? null;
  const page = (() => {
    if (!orgId && !["sessions", "signing-keys"].includes(route)) return <div className="empty">You are not in any organization yet.</div>;
    switch (route) {
      case "members": return <MembersPage orgId={orgId!} me={me} />;
      case "keys": return <KeysPage orgId={orgId!} />;
      case "sessions": return <SessionsPage onSignedOut={logout} />;
      case "audit": return <AuditPage orgId={orgId!} />;
      case "gateway": return <GatewayPage orgId={orgId!} />;
      case "signing-keys": return <SigningKeysPage />;
      default: return <OverviewPage orgId={orgId!} me={me} go={go} />;
    }
  })();

  return (
    <div className="shell">
      <aside className="side">
        <a className="brand brand--side" href="/"><span className="brand__mark" aria-hidden="true" />Credence</a>
        <label className="org-switch">
          <span>Organization</span>
          <select value={orgId ?? ""} onChange={(e) => switchOrg(e.target.value)}>
            {me.orgs.map((o) => (
              <option key={o.id} value={o.id}>{o.name}</option>
            ))}
          </select>
        </label>
        <nav aria-label="Console">
          {ROUTES.filter((r) => !("admin" in r) || me.user.isPlatformAdmin).map((r) => (
            <a key={r.path} href={`/console/${r.path}`} className={route === r.path ? "is-on" : ""} onClick={(e) => { e.preventDefault(); go(r.path); }}>
              {r.label}
            </a>
          ))}
        </nav>
        <div className="side__foot">
          <div className="who"><b>{me.user.name}</b><span>{me.user.email}</span>{org && <span className="role">{org.role} · {org.plan}</span>}</div>
          <button className="btn btn--ghost" onClick={logout}>Sign out</button>
        </div>
      </aside>
      <main className="main">{page}</main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
