/**
 * Enclave plans, from 7_Fellow (src/server/usage/plans.ts): quotas live in code; the org row
 * stores the plan and an optional override. null = unlimited. Portico enforces apiRequestsPerDay.
 */
export const PLANS = {
  free: { name: "Free", apiRequestsPerDay: 5_000 },
  pro: { name: "Pro", apiRequestsPerDay: 250_000 },
  enterprise: { name: "Enterprise", apiRequestsPerDay: null },
} as const satisfies Record<string, { name: string; apiRequestsPerDay: number | null }>;

export type PlanId = keyof typeof PLANS;

export function planLimits(plan: string, override: number | null | undefined): { plan: PlanId; apiRequestsPerDay: number | null } {
  const id: PlanId = plan in PLANS ? (plan as PlanId) : "free";
  return { plan: id, apiRequestsPerDay: override ?? PLANS[id].apiRequestsPerDay };
}
