/**
 * Enclave roles, as in 7_Fellow (src/server/authorization/permissions.ts): five org roles ranked
 * guest < viewer < member < admin < owner. Pure functions; the matrix is tested exhaustively and
 * with fast-check (tests/rbac.test.ts).
 */
export const ROLES = ["owner", "admin", "member", "viewer", "guest"] as const;
export type Role = (typeof ROLES)[number];

export const RANK: Record<Role, number> = { guest: 0, viewer: 1, member: 2, admin: 3, owner: 4 };

export const PERMISSIONS = [
  "org:read",
  "members:read",
  "members:manage",
  "keys:read",
  "keys:manage",
  "audit:read",
  "usage:read",
  "org:delete",
] as const;
export type Permission = (typeof PERMISSIONS)[number];

const MATRIX: Record<Role, readonly Permission[]> = {
  owner: PERMISSIONS,
  admin: ["org:read", "members:read", "members:manage", "keys:read", "keys:manage", "audit:read", "usage:read"],
  member: ["org:read", "members:read", "keys:read", "usage:read"],
  viewer: ["org:read", "members:read", "usage:read"],
  guest: ["org:read"],
};

export function isRole(v: unknown): v is Role {
  return typeof v === "string" && (ROLES as readonly string[]).includes(v);
}

export function can(role: Role | null | undefined, perm: Permission): boolean {
  return !!role && MATRIX[role].includes(perm);
}

export function permissionsOf(role: Role): readonly Permission[] {
  return MATRIX[role];
}

/** Grant rule (INV-7): needs members:manage, and never above your own rank. */
export function canGrant(granter: Role | null | undefined, target: Role): boolean {
  return can(granter, "members:manage") && RANK[target] <= RANK[granter!];
}

/** Changing or removing an existing member: you must also outrank-or-equal their current role. */
export function canModifyMember(granter: Role | null | undefined, current: Role, next: Role | null): boolean {
  if (!can(granter, "members:manage")) return false;
  if (RANK[current] > RANK[granter!]) return false;
  return next === null || RANK[next] <= RANK[granter!];
}
