/**
 * INV-7: Enclave roles. Pure matrix checks (exhaustive + fast-check) and API-level checks,
 * including the last-owner race.
 */
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { can, canGrant, canModifyMember, PERMISSIONS, RANK, ROLES, type Role } from "../src/credence/rbac.js";
import { call, signup, startStack, type Stack } from "./helpers/stack.js";

let s: Stack;
beforeAll(async () => {
  s = await startStack();
});
afterAll(async () => s.close());

const role = fc.constantFrom(...ROLES);

describe("permission matrix (pure)", () => {
  it("permissions are monotonic in rank: a higher role can do everything a lower role can", () => {
    fc.assert(
      fc.property(role, role, fc.constantFrom(...PERMISSIONS), (a, b, p) => {
        if (RANK[a] >= RANK[b] && can(b, p)) expect(can(a, p)).toBe(true);
      }),
    );
  });

  it("nobody can grant a role above their own, and only managers can grant at all", () => {
    fc.assert(
      fc.property(role, role, (granter, target) => {
        const ok = canGrant(granter, target);
        if (ok) expect(RANK[target]).toBeLessThanOrEqual(RANK[granter]);
        if (!can(granter, "members:manage")) expect(ok).toBe(false);
      }),
    );
    expect(canGrant("admin", "owner")).toBe(false);
    expect(canGrant("owner", "owner")).toBe(true);
    expect(canGrant("member", "guest")).toBe(false);
  });

  it("an admin cannot demote or remove an owner", () => {
    for (const next of [...ROLES, null] as (Role | null)[]) expect(canModifyMember("admin", "owner", next)).toBe(false);
  });

  it("guest and viewer cannot read keys or audit; only owner can delete the org", () => {
    expect(can("guest", "keys:read")).toBe(false);
    expect(can("viewer", "audit:read")).toBe(false);
    expect(ROLES.filter((r) => can(r, "org:delete"))).toEqual(["owner"]);
  });
});

describe("RBAC over the API", () => {
  async function orgWith(roles: Role[]) {
    const owner = await signup(s.credenceUrl, "o");
    const members: Record<string, Awaited<ReturnType<typeof signup>>> = {};
    for (const r of roles) {
      const m = await signup(s.credenceUrl, r);
      const add = await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/members`, { token: owner.access, body: { email: m.email, role: r } });
      expect(add.status).toBe(201);
      members[r] = m;
    }
    return { owner, members };
  }

  it("non-members get 404 (not 403) on every org resource", async () => {
    const { owner } = await orgWith([]);
    const stranger = await signup(s.credenceUrl, "stranger");
    for (const path of ["", "/members", "/keys", "/audit", "/usage"]) {
      const r = await call(s.credenceUrl, "GET", `/v1/orgs/${owner.orgId}${path}`, { token: stranger.access });
      expect(r.status).toBe(404);
    }
  });

  it("each role sees exactly what the matrix allows", async () => {
    const { owner, members } = await orgWith(["admin", "member", "viewer", "guest"]);
    const expectStatus: Record<string, Record<Role, number>> = {
      "/keys": { owner: 200, admin: 200, member: 200, viewer: 403, guest: 403 },
      "/audit": { owner: 200, admin: 200, member: 403, viewer: 403, guest: 403 },
      "/members": { owner: 200, admin: 200, member: 200, viewer: 200, guest: 403 },
    };
    const who = { owner, ...members } as unknown as Record<Role, { access: string }>;
    for (const [path, byRole] of Object.entries(expectStatus)) {
      for (const r of ROLES) {
        const res = await call(s.credenceUrl, "GET", `/v1/orgs/${owner.orgId}${path}`, { token: who[r].access });
        expect({ path, r, status: res.status }).toEqual({ path, r, status: byRole[r] });
      }
    }
    // member cannot create keys; admin can
    expect((await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/keys`, { token: members.member!.access, body: { name: "x" } })).status).toBe(403);
    expect((await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/keys`, { token: members.admin!.access, body: { name: "x" } })).status).toBe(201);
  });

  it("admin cannot grant owner or demote the owner", async () => {
    const { owner, members } = await orgWith(["admin"]);
    const extra = await signup(s.credenceUrl, "extra");
    expect((await call(s.credenceUrl, "POST", `/v1/orgs/${owner.orgId}/members`, { token: members.admin!.access, body: { email: extra.email, role: "owner" } })).status).toBe(403);
    expect((await call(s.credenceUrl, "PATCH", `/v1/orgs/${owner.orgId}/members/${owner.userId}`, { token: members.admin!.access, body: { role: "member" } })).status).toBe(403);
  });

  it("the last owner cannot leave or be demoted", async () => {
    const { owner } = await orgWith([]);
    const leave = await call(s.credenceUrl, "DELETE", `/v1/orgs/${owner.orgId}/members/${owner.userId}`, { token: owner.access });
    expect(leave.status).toBe(409);
    expect(leave.body.error.code).toBe("LAST_OWNER");
    expect((await call(s.credenceUrl, "PATCH", `/v1/orgs/${owner.orgId}/members/${owner.userId}`, { token: owner.access, body: { role: "admin" } })).status).toBe(409);
  });

  it("race: two owners demoting each other concurrently leave exactly one owner", async () => {
    const { owner, members } = await orgWith(["owner"]);
    const second = members.owner!;
    const [a, b] = await Promise.all([
      call(s.credenceUrl, "PATCH", `/v1/orgs/${owner.orgId}/members/${second.userId}`, { token: owner.access, body: { role: "admin" } }),
      call(s.credenceUrl, "PATCH", `/v1/orgs/${owner.orgId}/members/${owner.userId}`, { token: second.access, body: { role: "admin" } }),
    ]);
    // One wins. The loser is refused either as "last owner" (409) or, if it re-reads its own role
    // after the winner committed, as no longer an owner (403). Never two successes.
    const statuses = [a.status, b.status].sort();
    expect(statuses[0]).toBe(200);
    expect([403, 409]).toContain(statuses[1]);
    const list = await call(s.credenceUrl, "GET", `/v1/orgs/${owner.orgId}/members`, { token: a.status === 200 ? owner.access : second.access });
    expect(list.body.members.filter((m: { role: string }) => m.role === "owner")).toHaveLength(1);
  });

  it("switch-org only to orgs you belong to", async () => {
    const a = await signup(s.credenceUrl, "swa");
    const b = await signup(s.credenceUrl, "swb");
    expect((await call(s.credenceUrl, "POST", "/v1/auth/switch-org", { token: a.access, body: { orgId: b.orgId } })).status).toBe(404);
  });
});
