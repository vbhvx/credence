/** Sign-in flows (login, sign-up, second factor, forgot/reset password), email verification and the Security page. */
import { useEffect, useState } from "react";
import { api, ApiError, setAccess } from "./api";
import type { Me } from "./pages";

const qs = () => new URLSearchParams(location.search);

function Shell({ title, lead, children }: { title: string; lead?: string; children: React.ReactNode }) {
  return (
    <div className="auth">
      <div className="auth__card">
        <a className="brand" href="/"><span className="brand__mark" aria-hidden="true" />Credence</a>
        <h1>{title}</h1>
        {lead && <p className="muted">{lead}</p>}
        {children}
      </div>
    </div>
  );
}

function errText(e: unknown, fallback: string): string {
  const x = e as ApiError;
  if (x.code === "RATE_LIMITED") return "Too many attempts. Wait a few minutes and try again.";
  if (x.code === "VALIDATION_FAILED") return "Check the fields: passwords need 12 characters or more.";
  return fallback || x.message;
}

type Mode = "login" | "signup" | "forgot" | "mfa";

export function SignIn({ onDone }: { onDone: () => void }) {
  const [mode, setMode] = useState<Mode>(qs().get("mode") === "signup" ? "signup" : "login");
  const plan = qs().get("plan");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setInfo(null);
    try {
      if (mode === "forgot") {
        await api("/v1/auth/password/forgot", { method: "POST", body: { email } });
        setInfo("If an account exists for that address, a reset link is on its way. In development it is written to the server log.");
        return;
      }
      const r = mode === "mfa"
        ? await api("/v1/auth/login/mfa", { method: "POST", body: { mfaToken, code } })
        : await api(`/v1/auth/${mode}`, { method: "POST", body: mode === "login" ? { email, password, useCookie: true } : { email, password, name, useCookie: true } });
      if (r.mfaRequired) {
        // The login step was done in cookie mode; the second step must keep it.
        setMfaToken(r.mfaToken);
        setMode("mfa");
        return;
      }
      setAccess(r.accessToken);
      history.replaceState(null, "", location.pathname);
      onDone();
    } catch (err) {
      setError(errText(err, mode === "login" ? "Email or password is wrong." : mode === "mfa" ? "That code is not valid." : ""));
    } finally {
      setBusy(false);
    }
  }

  const title = { login: "Sign in to the console", signup: "Create an account", forgot: "Reset your password", mfa: "Two-factor code" }[mode];
  return (
    <Shell title={title} lead={mode === "mfa" ? "Enter the 6-digit code from your authenticator app, or one of your recovery codes." : mode === "forgot" ? "Enter your email and we will send a reset link." : "Demo data only. Passwords are hashed with Argon2id; the refresh token stays in an HttpOnly cookie."}>
      {mode === "signup" && plan && <p className="notice">You chose the {plan} plan. Plans differ only by daily request limits; nothing is charged.</p>}
      <form onSubmit={submit} className="form">
        {mode === "signup" && <label>Name<input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} autoComplete="name" /></label>}
        {mode !== "mfa" && <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" /></label>}
        {(mode === "login" || mode === "signup") && (
          <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={mode === "signup" ? 12 : 1} autoComplete={mode === "login" ? "current-password" : "new-password"} /></label>
        )}
        {mode === "mfa" && <label>Code<input value={code} onChange={(e) => setCode(e.target.value)} required autoComplete="one-time-code" inputMode="text" maxLength={32} /></label>}
        {error && <p className="error" role="alert">{error}</p>}
        {info && <p className="notice notice--ok" role="status">{info}</p>}
        <button className="btn btn--primary" disabled={busy}>{busy ? "Working…" : { login: "Sign in", signup: "Create account", forgot: "Send reset link", mfa: "Verify" }[mode]}</button>
      </form>
      {mode === "login" && <button className="link" onClick={() => setMode("forgot")}>Forgot password?</button>}
      {mode === "forgot" || mode === "mfa" ? (
        <button className="link" onClick={() => { setMode("login"); setError(null); }}>Back to sign in</button>
      ) : (
        <button className="link" onClick={() => setMode(mode === "login" ? "signup" : "login")}>{mode === "login" ? "No account? Create one" : "Have an account? Sign in"}</button>
      )}
    </Shell>
  );
}

// React StrictMode runs effects twice; a one-time token must be spent once.
const spent = new Map<string, Promise<unknown>>();

export function VerifyEmailPage({ onDone }: { onDone: () => void }) {
  const token = qs().get("token") ?? "";
  const [state, setState] = useState<"working" | "ok" | "bad">("working");
  useEffect(() => {
    if (!spent.has(token)) spent.set(token, api("/v1/auth/verify-email", { method: "POST", body: { token } }));
    spent.get(token)!.then(() => setState("ok"), () => setState("bad"));
  }, [token]);
  return (
    <Shell title={state === "ok" ? "Email verified" : state === "bad" ? "Link not valid" : "Verifying…"}>
      {state === "bad" && <p className="error">This link is invalid, already used or expired. Sign in and resend the verification mail from Security.</p>}
      {state === "ok" && <p className="notice notice--ok">Your email address is verified.</p>}
      <button className="btn btn--primary" onClick={onDone} style={{ marginTop: 16 }}>Continue to the console</button>
    </Shell>
  );
}

export function ResetPasswordPage({ onDone }: { onDone: () => void }) {
  const token = qs().get("token") ?? "";
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/v1/auth/password/reset", { method: "POST", body: { token, password } });
      setAccess(null);
      setOk(true);
    } catch (err) {
      setError((err as ApiError).code === "TOKEN_INVALID" ? "This link is invalid, already used or expired. Request a new one." : errText(err, ""));
    }
  }
  return (
    <Shell title="Choose a new password" lead="You will be signed out everywhere and can then sign in with the new password.">
      {ok ? (
        <>
          <p className="notice notice--ok">Password changed. All sessions were signed out.</p>
          <button className="btn btn--primary" onClick={onDone} style={{ marginTop: 16 }}>Sign in</button>
        </>
      ) : (
        <form onSubmit={submit} className="form">
          <label>New password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} maxLength={128} autoComplete="new-password" /></label>
          {error && <p className="error" role="alert">{error}</p>}
          <button className="btn btn--primary">Set password</button>
        </form>
      )}
    </Shell>
  );
}

export function VerifyBanner({ me }: { me: Me }) {
  const [msg, setMsg] = useState<string | null>(null);
  if (me.user.emailVerified) return null;
  async function resend() {
    try {
      await api("/v1/auth/verify-email/resend", { method: "POST" });
      setMsg("Verification mail sent. In development it is written to the server log.");
    } catch (e) {
      setMsg(errText(e, ""));
    }
  }
  return (
    <div className="notice" role="status" style={{ marginBottom: 16 }}>
      Your email address is not verified. {msg ?? <button className="link" style={{ margin: 0 }} onClick={resend}>Resend the link</button>}
    </div>
  );
}

export function SecurityPage({ me, reloadMe }: { me: Me; reloadMe: () => void }) {
  const [status, setStatus] = useState<{ enabled: boolean; recoveryCodesRemaining: number } | null>(null);
  const [setup, setSetup] = useState<{ secret: string; otpauthUri: string } | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => api("/v1/me/mfa").then(setStatus);
  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  async function run(fn: () => Promise<void>) {
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError((e as ApiError).code === "PASSWORD_INCORRECT" ? "Password is incorrect." : (e as ApiError).code === "CODE_INVALID" ? "That code is not valid." : errText(e, ""));
    }
  }

  return (
    <>
      <header className="page-head"><div><h1>Security</h1><p className="muted">Email verification and two-factor sign-in for {me.user.email}.</p></div></header>
      {error && <p className="error" role="alert">{error}</p>}
      <section className="panel">
        <h2>Email</h2>
        <p>{me.user.emailVerified ? "Verified." : "Not verified yet. Use the link at the top of the page to resend the mail."}</p>
      </section>
      <section className="panel" style={{ marginTop: 16 }}>
        <h2>Two-factor authentication</h2>
        {!status ? <p className="muted">Loading…</p> : status.enabled ? (
          <>
            <p>On. {status.recoveryCodesRemaining} recovery codes left.</p>
            <form className="form" style={{ maxWidth: 360, marginTop: 12 }} onSubmit={(e) => e.preventDefault()}>
              <label>Confirm with your password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></label>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn" disabled={!password} onClick={() => run(async () => { setCodes((await api("/v1/me/mfa/recovery-codes", { method: "POST", body: { password } })).recoveryCodes); setPassword(""); await load(); })}>New recovery codes</button>
                <button className="btn btn--danger" disabled={!password} onClick={() => run(async () => { await api("/v1/me/mfa/disable", { method: "POST", body: { password } }); setPassword(""); setCodes(null); await load(); reloadMe(); })}>Turn off</button>
              </div>
            </form>
          </>
        ) : setup ? (
          <form className="form" style={{ maxWidth: 420 }} onSubmit={(e) => { e.preventDefault(); run(async () => { const r = await api("/v1/me/mfa/enable", { method: "POST", body: { code } }); setCodes(r.recoveryCodes); setSetup(null); setCode(""); await load(); reloadMe(); }); }}>
            <p>Add this key to an authenticator app (time-based, 6 digits), then enter the code it shows.</p>
            <p><span className="mono">{setup.secret}</span></p>
            <p className="muted" style={{ wordBreak: "break-all" }}>{setup.otpauthUri}</p>
            <label>Code<input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" maxLength={6} pattern="\d{6}" required autoComplete="one-time-code" /></label>
            <button className="btn btn--primary">Turn on</button>
          </form>
        ) : (
          <>
            <p className="muted">Ask for an authenticator code after the password on every sign-in.</p>
            <button className="btn btn--primary" style={{ marginTop: 12 }} onClick={() => run(async () => setSetup(await api("/v1/me/mfa/setup", { method: "POST" })))}>Set up</button>
          </>
        )}
        {codes && (
          <div className="notice notice--ok" style={{ marginTop: 16 }}>
            <b>Recovery codes. Each works once. They are shown only now; store them somewhere safe.</b>
            <ul className="events" style={{ fontFamily: "var(--mono)", columns: 2 }}>{codes.map((c) => <li key={c}>{c}</li>)}</ul>
          </div>
        )}
      </section>
    </>
  );
}
