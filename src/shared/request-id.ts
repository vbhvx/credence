import crypto from "node:crypto";

/** INV-13: inbound ids are accepted only if they match this; anything else is replaced. */
export const REQUEST_ID_RE = /^[A-Za-z0-9._-]{8,128}$/;

export function acceptOrCreateRequestId(inbound: unknown): string {
  if (typeof inbound === "string" && REQUEST_ID_RE.test(inbound)) return inbound;
  return `req_${crypto.randomBytes(12).toString("hex")}`;
}
