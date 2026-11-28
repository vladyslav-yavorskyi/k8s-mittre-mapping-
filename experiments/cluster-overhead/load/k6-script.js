// Ruch HTTP w stałym tempie (constant-arrival-rate) do lokalnego nginx.
import http from 'k6/http';
import { check } from 'k6';

const RATE   = Number(__ENV.HTTP_ARRIVAL_RATE || 200);
const WINDOW = Number(__ENV.WINDOW_SEC || 600);
const TARGET = __ENV.TARGET_URL;

export const options = {
  discardResponseBodies: true,
  scenarios: {
    stala_czestosc: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: `${WINDOW}s`,
      preAllocatedVUs: Number(__ENV.HTTP_PREALLOC_VUS || 50),
      maxVUs:          Number(__ENV.HTTP_MAX_VUS || 200),
    },
  },
  thresholds: {
    http_req_duration: ['p(95)<100000'],
  },
};

export default function () {
  const res = http.get(TARGET);
  check(res, { 'status 200': (r) => r.status === 200 });
}

export function handleSummary(data) {
  const m = data.metrics;
  const p95   = m.http_req_duration ? m.http_req_duration.values['p(95)'] : null;
  const avg   = m.http_req_duration ? m.http_req_duration.values['avg']   : null;
  const count = m.http_reqs ? m.http_reqs.values.count : null;
  const rps   = m.http_reqs ? m.http_reqs.values.rate  : null;
  const dropped = m.dropped_iterations ? m.dropped_iterations.values.count : 0;
  const line = `K6SUMMARY node=${__ENV.NODE_NAME || 'unknown'} ` +
    `p95_ms=${p95!=null?p95.toFixed(3):'NA'} avg_ms=${avg!=null?avg.toFixed(3):'NA'} ` +
    `reqs=${count} rps=${rps!=null?rps.toFixed(2):'NA'} dropped=${dropped}`;
  return { stdout: line + '\n' };
}

