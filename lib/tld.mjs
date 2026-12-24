// Registrable-domain ("apex") extraction with a PSL-lite. The full Public Suffix List is
// thousands of entries; this covers the common multi-part country suffixes so a target on
// foo.co.uk resolves to foo.co.uk (not co.uk). Falls back to last-2-labels for everything
// else — correct for .com/.io/.xyz and every drop target we actually hit.
const MULTI = new Set([
  'co.uk', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk', 'ac.uk', 'gov.uk', 'nhs.uk', 'police.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz', 'school.nz',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp', 'gr.jp',
  'co.kr', 'or.kr', 'ne.kr', 're.kr', 'go.kr', 'ac.kr',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'ind.in', 'gov.in', 'ac.in', 'edu.in', 'res.in',
  'co.za', 'net.za', 'org.za', 'gov.za', 'ac.za', 'web.za',
  'com.mx', 'com.ar', 'com.sg', 'com.tr', 'com.hk', 'com.tw', 'com.my', 'com.ph', 'com.vn', 'com.co',
  'co.il', 'co.id', 'co.th', 'com.sa', 'com.ua', 'com.pl', 'com.ng', 'com.pk', 'com.eg', 'com.kw',
]);

export function registrableDomain(hostname) {
  const p = String(hostname).toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (p.length <= 2) return p.join('.');
  const last2 = p.slice(-2).join('.');
  return (MULTI.has(last2) ? p.slice(-3) : p.slice(-2)).join('.');
}
