import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, refreshSession, setAccess } from "./api";
import { ResetPasswordPage, SecurityPage, SignIn, VerifyBanner, VerifyEmailPage } from "./account";
import { AuditPage, GatewayPage, KeysPage, MembersPage, OverviewPage, SessionsPage, SigningKeysPage, type Me } from "./pages";
import "./app.css";

const ROUTES = [
  { path: "", label: "Overview" },
  { path: "members", label: "Members" },
  { path: "keys", label: "API keys" },
  { path: "sessions", label: "Sessions" },
  { path: "security", label: "Security" },
  { path: "audit", label: "Audit log" },
  { path: "gateway", label: "Gateway" },
  { path: "signing-keys", label: "Signing keys", admin: true },
] as const;

function currentRoute(): string {
  return location.pathname.replace(/^\/console\/?/, "").replace(/\/$/, "");
}

/** Emailed-link pages work signed in or out; every other route needs a session. */
const PUBLIC_ROUTES = ["verify-email", "reset-password"];
const KNOWN = [...ROUTES.map((r) => r.path), ...PUBLIC_ROUTES];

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

  // Unknown address: dashboard when signed in, sign-in page when signed out (both live at /console/).
  const unknown = !KNOWN.includes(route);
  useEffect(() => {
    if (state === "loading") return;
    if (unknown) {
      history.replaceState(null, "", "/console/");
      setRoute("");
    } else if (state === "in" && location.search && !PUBLIC_ROUTES.includes(route)) {
      history.replaceState(null, "", location.pathname); // drop ?mode=signup&plan=... once signed in
    }
  }, [state, unknown, route]);

  if (state === "loading") return <div className="boot">Loading…</div>;
  const backToStart = () => {
    history.replaceState(null, "", "/console/");
    setRoute("");
    setState("loading");
    refreshSession().then((ok) => (ok ? loadMe() : setState("out")));
  };
  if (route === "verify-email") return <VerifyEmailPage onDone={backToStart} />;
  if (route === "reset-password") return <ResetPasswordPage onDone={() => { history.replaceState(null, "", "/console/"); setRoute(""); setMe(null); setState("out"); }} />;
  if (state === "out" || !me) return <SignIn onDone={loadMe} />;

  const orgId = me.session.orgId;
  const org = me.orgs.find((o) => o.id === orgId) ?? null;
  const page = (() => {
    if (!orgId && !["sessions", "security", "signing-keys"].includes(route)) return <div className="empty">You are not in any organization yet.</div>;
    switch (route) {
      case "members": return <MembersPage orgId={orgId!} me={me} />;
      case "keys": return <KeysPage orgId={orgId!} />;
      case "security": return <SecurityPage me={me} reloadMe={loadMe} />;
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
      <main className="main"><VerifyBanner me={me} />{page}</main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
