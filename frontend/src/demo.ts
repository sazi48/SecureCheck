export const demoReport = {
  domain: "studio.example",
  dns: {
    a: ["192.0.2.10"], aaaa: [], mx: ["10 mail.studio.example"],
    txt: ["v=spf1 -all"],
  },
  spf: { found: true, record: "v=spf1 -all" },
  dmarc: { found: true, record: "v=DMARC1; p=reject" },
  https: { available: true, status_code: 200, final_url: "https://studio.example/" },
  tls: { valid: true, expired: false, days_until_expiration: 60, not_after: "2027-02-27" },
  security_headers: {
    available: true,
    status_code: 200,
    assessment: {
      strict_transport_security: { name: "HSTS", present: true, status: "present" },
      content_security_policy: { name: "Content-Security-Policy", present: false, status: "missing" },
      x_content_type_options: { name: "X-Content-Type-Options", present: true, status: "present" },
      x_frame_options: { name: "X-Frame-Options", present: true, status: "present" },
      referrer_policy: { name: "Referrer-Policy", present: true, status: "present" },
    },
  },
  security_score: {
    score: 95, grade: "excellent", disclaimer: "demo",
    findings: [{
      check: "content_security_policy", severity: "low", deduction: 5,
      message: "Сайт не передаёт заголовок Content-Security-Policy.",
      recommendation: "Проверьте политику в режиме отчётности перед включением блокировки.",
    }],
  },
};
