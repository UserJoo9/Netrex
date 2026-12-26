// Long panel actions are server jobs: the POST answers at once with
// {running: true, job: "<name>"} and the panel follows GET /api/jobs/<name>.
// runJob hides that: it returns the finished result exactly like the plain
// api.post callers used to make. A quick action still answers in one round
// trip (the server waits a couple of seconds before handing off).
import { api } from "./api.js";
import { t } from "./i18n.js";

export async function awaitJob(name, { every = 1500, maxMs = 1800000 } = {}) {
  const t0 = Date.now();
  for (;;) {
    await new Promise((r) => setTimeout(r, every));
    let st = null;
    try { st = await api.get("/api/jobs/" + encodeURIComponent(name)); }
    catch (e) {
      // While the line is being rebuilt (WAN apply, renew) status reads fail:
      // that is the work in progress, not a failure. A real answer (401, 404,
      // a 5xx with a message) is.
      if (e && e.status) throw e;
      if (Date.now() - t0 > maxMs) throw e;
      continue;
    }
    if (st.running) { if (Date.now() - t0 > maxMs) throw new Error(t("err.slow")); continue; }
    if (st.ok === false) throw new Error(st.error || t("dr.failed"));
    // ok null with nothing running: the box restarted (or the service was
    // reloaded) while the job was in flight, so the outcome is unknown — say
    // that instead of returning an empty result.
    if (st.ok !== true) throw new Error(t("err.slow"));
    return st.result;
  }
}

export async function runJob(path, body, opts) {
  const r = await api.post(path, body);
  if (r && r.running === true && r.job) return await awaitJob(r.job, opts);
  return r;
}
