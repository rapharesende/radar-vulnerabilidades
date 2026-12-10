const BROADCOM_SEGMENTS = ['VC']; // VMware Cloud Foundation / VMware security advisories
const BROADCOM_API = 'https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/';
const SOURCES = [
  { vendor: 'Cisco', category: 'Rede / Segurança', url: 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml', sourceUrl: 'https://sec.cloudapps.cisco.com/security/center/rss.x?i=44' },
  { vendor: 'Microsoft', category: 'Sistemas / Cloud', url: 'https://api.msrc.microsoft.com/update-guide/rss', sourceUrl: 'https://msrc.microsoft.com/update-guide' },
  { vendor: 'Ubuntu', category: 'Linux', url: 'https://ubuntu.com/security/notices/rss.xml', sourceUrl: 'https://ubuntu.com/security/notices' },
  { vendor: 'Debian', category: 'Linux', url: 'https://www.debian.org/security/dsa.en.rdf', sourceUrl: 'https://www.debian.org/security/' },
  { vendor: 'Red Hat', category: 'Linux', url: 'https://www.redhat.com/en/rss/blog/channel/security', sourceUrl: 'https://access.redhat.com/security/security-updates/' }
];

const decode = (s = '') => s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/\s+/g, ' ').trim();
function tag(block, names) {
  for (const name of names) {
    const re = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${name}>`, 'i');
    const m = block.match(re); if (m) return decode(m[1]);
  }
  return '';
}
function parse(xml, source) {
  const blocks = xml.match(/<(?:item|entry)\b[\s\S]*?<\/(?:item|entry)>/gi) || [];
  return blocks.slice(0, 40).map(b => {
    const title = tag(b, ['title']);
    let link = tag(b, ['link']);
    if (!link) link = (b.match(/<link[^>]+href=["']([^"']+)/i) || [])[1] || '';
    const date = tag(b, ['pubDate','published','updated','dc:date','date']);
    const description = tag(b, ['description','summary','content:encoded','content']);
    const ids = [...new Set((title + ' ' + description).match(/CVE-\d{4}-\d{4,}/g) || [])];
    return { vendor: source.vendor, category: source.category, title, link, date, description: description.slice(0, 900), cves: ids, source: source.sourceUrl };
  }).filter(x => x.title && x.link);
}
async function fetchBroadcom() {
  const collected = [];
  const errors = [];
  for (const segment of BROADCOM_SEGMENTS) {
    try {
      const response = await fetch(BROADCOM_API, {
        method: 'POST',
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ pageNumber: 0, pageSize: 50, searchVal: '', segment,
          sortInfo: { column: 'published', order: 'DESC' } }),
        signal: AbortSignal.timeout(15000)
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const payload = await response.json();
      const list = payload?.data?.list || payload?.data?.content || [];
      if (!Array.isArray(list)) throw new Error('Formato inesperado na resposta Broadcom');
      for (const row of list) {
        const title = row.title || row.subject || row.advisoryTitle || '';
        const link = row.notificationUrl || row.url || (row.notificationId ? `https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/${row.notificationId}` : '');
        const cves = [...new Set(String(row.affectedCve || row.cves || '').match(/CVE-\d{4}-\d{4,}/g) || [])];
        if (!title || !link) continue;
        collected.push({ vendor: 'Broadcom / VMware', category: 'Virtualização / Cloud', title,
          link, date: row.published || row.updated || '',
          description: [row.severity, row.status, row.supportProducts, row.affectedCve].filter(Boolean).join(' · ').slice(0,900),
          cves, source: 'https://support.broadcom.com/web/ecx/security-advisory?segment=VC',
          severity: row.severity || '', status: row.status || '', cvss: row.cvss || '' });
      }
    } catch (e) { errors.push(e.message); }
  }
  if (!collected.length) throw new Error(errors.join('; ') || 'Nenhum aviso Broadcom retornado');
  return collected;
}

export default async () => {
  const results = await Promise.all(SOURCES.map(async source => {
    try {
      const r = await fetch(source.url, { headers: { Accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml' }, signal: AbortSignal.timeout(12000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const xml = await r.text();
      const items = parse(xml, source);
      if (!items.length) throw new Error('Feed sem itens reconhecíveis');
      return { vendor: source.vendor, ok: true, count: items.length, items };
    } catch (e) {
      return { vendor: source.vendor, ok: false, count: 0, error: e.message, items: [] };
    }
  }));
  try {
    const items = await fetchBroadcom();
    results.push({ vendor: 'Broadcom / VMware', ok: true, count: items.length, items });
  } catch (e) {
    results.push({ vendor: 'Broadcom / VMware', ok: false, count: 0, error: e.message, items: [] });
  }
  const items = results.flatMap(x => x.items).sort((a,b) => new Date(b.date || 0) - new Date(a.date || 0));
  return new Response(JSON.stringify({ updatedAt: new Date().toISOString(), sources: results.map(({items,...s}) => s), items }), {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'public, max-age=300, s-maxage=900, stale-while-revalidate=3600' }
  });
};
