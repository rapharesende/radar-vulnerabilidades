const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export default async () => {
  const end = new Date();
  const start = new Date(end.getTime() - 24 * 60 * 60 * 1000);
  const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const nvdUrl = new URL(NVD_URL);
  nvdUrl.searchParams.set('pubStartDate', iso(start));
  nvdUrl.searchParams.set('pubEndDate', iso(end));
  nvdUrl.searchParams.set('resultsPerPage', '2000');

  const nvdHeaders = { Accept: 'application/json', 'User-Agent': 'RadarVulnerabilidadesTI/1.0' };
  if (process.env.NVD_API_KEY) nvdHeaders.apiKey = process.env.NVD_API_KEY;

  const [nvdResult, kevResult] = await Promise.allSettled([
    fetch(nvdUrl, { headers: nvdHeaders, signal: AbortSignal.timeout(20000) }),
    fetch(KEV_URL, { headers: { Accept: 'application/json', 'User-Agent': 'RadarVulnerabilidadesTI/1.0' }, signal: AbortSignal.timeout(20000), cache: 'no-store' })
  ]);

  let nvd = { ok: false, data: null, error: 'Falha ao consultar NVD.' };
  let kev = { ok: false, data: null, error: 'Falha ao consultar CISA KEV.' };

  if (nvdResult.status === 'fulfilled') {
    const response = nvdResult.value;
    if (response.ok) nvd = { ok: true, data: await response.json(), error: null };
    else nvd.error = `NVD respondeu HTTP ${response.status}${response.status === 403 ? ' (limite de consultas ou chave/API não autorizada)' : ''}.`;
  } else nvd.error = `NVD: ${nvdResult.reason?.name === 'TimeoutError' ? 'tempo limite excedido.' : (nvdResult.reason?.message || 'erro de conexão.')}`;

  if (kevResult.status === 'fulfilled') {
    const response = kevResult.value;
    if (response.ok) kev = { ok: true, data: await response.json(), error: null };
    else kev.error = `CISA KEV respondeu HTTP ${response.status}.`;
  } else kev.error = `CISA KEV: ${kevResult.reason?.name === 'TimeoutError' ? 'tempo limite excedido.' : (kevResult.reason?.message || 'erro de conexão.')}`;

  if (!nvd.ok && !kev.ok) {
    return new Response(JSON.stringify({ error: 'Não foi possível consultar NVD nem CISA KEV.', nvdError: nvd.error, kevError: kev.error }), {
      status: 502,
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
    });
  }

  return new Response(JSON.stringify({
    window: { start: iso(start), end: iso(end) },
    nvd: { ok: nvd.ok, data: nvd.data, error: nvd.error },
    kev: { ok: kev.ok, data: kev.data, error: kev.error }
  }), {
    status: 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'public, max-age=300, s-maxage=600, stale-while-revalidate=3600'
    }
  });
};
