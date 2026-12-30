const types = { A: 1, AAAA: 28, MX: 15, TXT: 16 } as const;
type RecordType = keyof typeof types;
type Answer = { type: number; data: string };
type DnsResponse = { Status: number; TC?: boolean; Answer?: Answer[] };

async function lookup(name: string, type: RecordType): Promise<string[] | null> {
  const params = new URLSearchParams({ name, type });
  for (const endpoint of ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"]) {
    try {
      const response = await fetch(endpoint + "?" + params, {
        credentials: "omit", referrerPolicy: "no-referrer", redirect: "error",
        headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(2500),
      });
      if (!response.ok) continue;
      const body: DnsResponse = await response.json();
      if (body.TC) continue;
      if (body.Status === 3) return [];
      if (body.Status !== 0 || (!body.Answer && !("Authority" in body))) continue;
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

export async function retryMissingDns(
  domain: string,
  records: Partial<Record<Lowercase<RecordType>, string[] | null>>,
  retryDmarc: boolean,
) {
  const retry = (type: RecordType) => {
    const value = records[type.toLowerCase() as Lowercase<RecordType>];
    return value === null ? lookup(domain, type) : value;
  };
  const [a, aaaa, mx, txt, dmarc] = await Promise.all([
    retry("A"), retry("AAAA"), retry("MX"), retry("TXT"),
    retryDmarc ? lookup("_dmarc." + domain, "TXT") : null,
  ]);
  return { dns: { a, aaaa, mx, txt }, spf: policy(txt ?? null, "v=spf1"), dmarc: policy(dmarc, "v=dmarc1") };
}
