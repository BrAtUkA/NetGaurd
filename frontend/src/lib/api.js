// Thin fetch wrapper — relative URLs route through Vite's /api proxy in dev,
// and production builds would be served by the same uvicorn so the same
// relative paths work there too.

const BASE = '/api'

async function req(path, opts = {}) {
  const res = await fetch(BASE + path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`${res.status} ${res.statusText}${text ? ': ' + text : ''}`)
  }
  return res.json()
}

export const api = {
  health:     () => req('/health'),
  version:    () => req('/version'),
  baseline:   () => req('/baseline'),

  alerts: {
    recent:        (limit = 100)            => req(`/alerts/recent?limit=${limit}`),
    byCategory:    (cat, limit = 100)       => req(`/alerts/by-category/${encodeURIComponent(cat)}?limit=${limit}`),
    bySeverity:    (sev, limit = 100)       => req(`/alerts/by-severity/${encodeURIComponent(sev)}?limit=${limit}`),
    bySrcIp:       (ip, limit = 100)        => req(`/alerts/by-src-ip/${encodeURIComponent(ip)}?limit=${limit}`),
    get:           (id)                     => req(`/alerts/${encodeURIComponent(id)}`),
    setFeedback:   (id, label, reason = null, by = 'operator') =>
      req(`/alerts/${encodeURIComponent(id)}/feedback`, {
        method: 'PATCH',
        body: JSON.stringify({ label, reason, by }),
      }),
  },

  flows: {
    recent:    (n = 60, limit = 500) => req(`/flows/recent?n_seconds=${n}&limit=${limit}`),
    bySrcIp:   (ip, limit = 500)     => req(`/flows/by-src-ip/${encodeURIComponent(ip)}?limit=${limit}`),
    count:     (n = 60)              => req(`/flows/count?n_seconds=${n}`),
    byId:      (id)                  => req(`/flows/${encodeURIComponent(id)}`),
    setFeedback: (id, label, reason = null, by = 'operator') =>
      req(`/flows/${encodeURIComponent(id)}/feedback`, {
        method: 'PATCH',
        body: JSON.stringify({ label, reason, by }),
      }),
  },

  geo: {
    // On-demand high-precision IP lookup. Returns merged GeoLite2 +
    // IPinfo API data. Used by the world-map tooltip when the user
    // hovers an arc long enough that we'd benefit from accurate
    // city/coords beyond what's in the inline flow doc.
    lookup:  (ip) => req(`/geo/lookup/${encodeURIComponent(ip)}`),
    // Full IP detail bundle: geo + RDAP (registry, abuse contact) +
    // reverse DNS + the operator's own flow history for this IP.
    // Powers the IpInfoModal.
    details: (ip) => req(`/geo/details/${encodeURIComponent(ip)}`),
    // Batch IPinfo enrichment for the world-map progressive load.
    // POST a list of IPs, get back precise coords / city / region
    // for each one IPinfo knows about (cached after first hit).
    precisionBatch: (ips) => req('/geo/precision-batch', {
      method: 'POST',
      body: JSON.stringify({ ips }),
    }),
  },

  agg: {
    topSourceIps:        (n = 300, limit = 10) => req(`/agg/top-source-ips?n_seconds=${n}&limit=${limit}`),
    categoryDistribution:(n = 3600)            => req(`/agg/category-distribution?n_seconds=${n}`),
    alertRate:           (n = 3600, b = 60)    => req(`/agg/alert-rate?n_seconds=${n}&bucket_seconds=${b}`),
    ipForensicTimeline:  (ip, n = 3600, lim = 200) =>
      req(`/agg/ip-forensic-timeline/${encodeURIComponent(ip)}?n_seconds=${n}&limit=${lim}`),
    anomalyHeatmap:      (n = 3600)            => req(`/agg/anomaly-heatmap?n_seconds=${n}`),
    portPressure:        (n = 1800)            => req(`/agg/port-pressure?n_seconds=${n}`),
    feedbackSummary:     ()                    => req(`/agg/feedback-summary`),
    confidenceTrend:     (n = 3600, b = 300)   => req(`/agg/confidence-trend?n_seconds=${n}&bucket_seconds=${b}`),
    throughput:          (n = 15)              => req(`/agg/throughput?n_seconds=${n}`),
    throughputSeries:    (n = 60, b = 1)       => req(`/agg/throughput-series?n_seconds=${n}&bucket_seconds=${b}`),
    geoDistribution:     (n = 900, alertsOnly = false, direction = 'all') =>
      req(`/agg/geo-distribution?n_seconds=${n}&alerts_only=${alertsOnly ? 'true' : 'false'}&direction=${encodeURIComponent(direction)}`),
    geoArcs:             (n = 300, limit = 20, alertsOnly = false, direction = 'all', q = '') =>
      req(`/agg/geo-arcs?n_seconds=${n}&limit=${limit}&alerts_only=${alertsOnly ? 'true' : 'false'}&direction=${encodeURIComponent(direction)}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
    geoArcsByCountry:    (country, n = 300, limit = 250, alertsOnly = false, direction = 'all', q = '') =>
      req(`/agg/geo-arcs/by-country/${encodeURIComponent(country)}?n_seconds=${n}&limit=${limit}&alerts_only=${alertsOnly ? 'true' : 'false'}&direction=${encodeURIComponent(direction)}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
    internalTraffic:     (n = 900) => req(`/agg/internal-traffic?n_seconds=${n}`),
    maxBytesPerIp:       (n = 900, alertsOnly = false, direction = 'all', q = '', country = '') =>
      req(`/agg/max-bytes-per-ip?n_seconds=${n}&alerts_only=${alertsOnly ? 'true' : 'false'}&direction=${encodeURIComponent(direction)}${q ? `&q=${encodeURIComponent(q)}` : ''}${country ? `&country=${encodeURIComponent(country)}` : ''}`),
  },

  models: {
    all:        () => req('/models/all'),
    comparison: () => req('/models/comparison'),
    get:        (track) => req(`/models/${encodeURIComponent(track)}`),
    refresh:    () => req('/models/refresh', { method: 'POST' }),
  },

  capture: {
    interfaces: () => req('/capture/interfaces'),
    status:     () => req('/capture/status'),
    start:      (interface_, duration_seconds = null, track = 'auto') =>
      req('/capture/start', {
        method: 'POST',
        body: JSON.stringify({ interface: interface_, duration_seconds, track }),
      }),
    stop:       () => req('/capture/stop', { method: 'POST' }),
  },

  replay: {
    datasets:   () => req('/replay/datasets'),
    tracks:     () => req('/replay/tracks'),
    status:     () => req('/replay/status'),
    start:      (datasetId, track = 'auto', speedPerSec = 8) =>
      req('/replay/start', {
        method: 'POST',
        body: JSON.stringify({ dataset_id: datasetId, track, speed_per_sec: speedPerSec }),
      }),
    stop:       () => req('/replay/stop', { method: 'POST' }),
  },
}
