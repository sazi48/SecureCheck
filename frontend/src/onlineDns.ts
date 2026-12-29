const types = { A: 1, AAAA: 28, MX: 15, TXT: 16 } as const;
type RecordType = keyof typeof types;
type Answer = { type: number; data: string };
type DnsResponse = { Status: number; TC?: boolean; Answer?: Answer[] };

export function hostname(input: string): string {
  const value = input.trim();
  if (/\s|\\/.test(value) || /^[a-z]+:\/\//i.test(value) && !/^https?:\/\//i.test(value)) {
    throw new Error("invalid");
  }
  const url = new URL(/^https?:\/\//i.test(value) ? value : "https://" + value);
  if (url.username || url.password || url.port || url.hostname.length > 253 ||
      /(?:^|\.)(?:localhost|local|internal|lan|home|invalid|test|example)$/.test(url.hostname) ||
      !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(url.hostname)) {
    throw new Error("invalid");
  }
  return url.hostname;
}

async function lookup(name: string, type: RecordType): Promise<string[] | null> {
  const params = new URLSearchParams({ name, type });
  for (const endpoint of ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"]) {
    try {
      const response = await fetch(endpoint + "?" + params, {
        credentials: "omit", referrerPolicy: "no-referrer", redirect: "error",
        headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(4500),
      });
      if (!response.ok) continue;
      const body: DnsResponse = await response.json();
      if (body.TC) continue;
      if (body.Status === 3) return [];
      if (body.Status !== 0) continue;
      return (body.Answer ?? []).filter(record => record.type === types[type])
        .map(record => type === "TXT"
          ? record.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "")
          : record.data);
    } catch {
      // Try the second resolver if the first is unreachable.
    }
  }
  return null;
}

function policy(records: string[] | null, prefix: string) {
  const record = records?.find(value => value.split(/[;\s]/, 1)[0].toLowerCase() === prefix);
  return { found: records === null ? null : Boolean(record), record: record ?? null };
}

export async function scanDns(domain: string) {
  const [a, aaaa, mx, txt, dmarc] = await Promise.all([
    lookup(domain, "A"), lookup(domain, "AAAA"), lookup(domain, "MX"),
    lookup(domain, "TXT"), lookup("_dmarc." + domain, "TXT"),
  ]);
  if ([a, aaaa, mx, txt, dmarc].every(records => records === null)) throw new Error("dns");
  return { domain, dns: { a, aaaa, mx, txt }, spf: policy(txt, "v=spf1"), dmarc: policy(dmarc, "v=dmarc1") };
}
