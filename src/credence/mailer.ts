/**
 * Dev mailer: nothing is ever sent. Messages are kept in a bounded in-memory outbox (tests and the
 * local console read it) and logged. A real provider would implement the same interface.
 */
export interface Mail {
  to: string;
  subject: string;
  text: string;
  link?: string;
  at: string;
}

export interface Mailer {
  send(m: Omit<Mail, "at">): void;
  outbox: Mail[];
}

export function devMailer(log: (msg: string) => void = (m) => console.log(m)): Mailer {
  const outbox: Mail[] = [];
  return {
    outbox,
    send(m) {
      outbox.push({ ...m, at: new Date().toISOString() });
      if (outbox.length > 200) outbox.shift();
      log(`[dev-mail] to=${m.to} subject="${m.subject}"${m.link ? ` link=${m.link}` : ""}`);
    },
  };
}
