// ROXY Gifts 2026 — Cloudflare Worker API backed by Turso (libSQL).
// No npm dependencies: talks to Turso's HTTP pipeline API with fetch.
// Secrets come ONLY from Worker secrets: TURSO_URL, TURSO_TOKEN.
// Passwords hashed PBKDF2-SHA256 (100k iterations, per-user salt). No setup action.
// Actions mirror the old Supabase RPC names/args/response shapes exactly,
// so the GitHub Pages frontend only changes its rpc() transport.

const enc = new TextEncoder();

function toArg(v) {
  if (v === null || v === undefined) return { type: "null" };
  if (typeof v === "number")
    return Number.isInteger(v)
      ? { type: "integer", value: String(v) }
      : { type: "float", value: v };
  return { type: "text", value: String(v) };
}
function fromCell(c) {
  if (!c || c.type === "null") return null;
  if (c.type === "integer") return Number(c.value);
  if (c.type === "float") return Number(c.value);
  return c.value;
}

// Default DB adapter: Turso HTTP pipeline. execute(sql, args) -> {rows:[{col:val}], affected, lastId}
export function tursoDb(url, token) {
  const host = String(url || "").replace(/^libsql:\/\//, "https://").replace(/\/$/, "");
  return {
    async execute(sql, args = []) {
      const r = await fetch(host + "/v2/pipeline", {
        method: "POST",
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        body: JSON.stringify({
          requests: [
            { type: "execute", stmt: { sql, args: args.map(toArg) } },
            { type: "close" },
          ],
        }),
      });
      if (!r.ok) throw new Error("turso http " + r.status);
      const j = await r.json();
      const res = j.results?.[0];
      if (res?.type === "error") throw new Error(res.error?.message || "turso error");
      const result = res.response.result;
      const cols = result.cols.map((c) => c.name);
      const rows = result.rows.map((row) =>
        Object.fromEntries(row.map((cell, i) => [cols[i], fromCell(cell)]))
      );
      return {
        rows,
        affected: result.affected_row_count,
        lastId: result.last_insert_rowid ? Number(result.last_insert_rowid) : null,
      };
    },
  };
}

// ---- password hashing: PBKDF2-SHA256 via WebCrypto, stored pbkdf2$iter$saltHex$hashHex
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16)));
async function pbkdf2(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations }, key, 256);
}
export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;
  return `pbkdf2$${iterations}$${hex(salt)}$${hex(await pbkdf2(password, salt, iterations))}`;
}
export async function verifyPassword(password, stored) {
  const [scheme, iter, saltHex, hashHex] = String(stored || "").split("$");
  if (scheme !== "pbkdf2") return false;
  const calc = hex(await pbkdf2(password, unhex(saltHex), Number(iter)));
  if (calc.length !== hashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < calc.length; i++) diff |= calc.charCodeAt(i) ^ hashHex.charCodeAt(i);
  return diff === 0;
}

const SESSION_ERR = { ok: false, error: "الجلسة انتهت، سجل دخول تاني" };
async function sessionSupervisor(db, token) {
  if (!token) return null;
  const { rows } = await db.execute(
    `select s.id, s.name, s.username from sessions ss
     join supervisors s on s.id = ss.supervisor_id
     where ss.token = ? and ss.expires_at > ?`,
    [String(token), new Date().toISOString()]);
  return rows[0] || null;
}
async function newSession(db, supervisorId) {
  const token = crypto.randomUUID();
  const expires = new Date(Date.now() + 12 * 3600 * 1000).toISOString();
  await db.execute("insert into sessions (token, supervisor_id, expires_at) values (?,?,?)",
    [token, supervisorId, expires]);
  return token;
}


export async function handle(action, args = {}, db) {
  switch (action) {
    case "login_supervisor": {
      const username = String(args.p_username || "").trim().toLowerCase();
      const { rows } = await db.execute(
        "select id, name, username, password_hash from supervisors where username = ?", [username]);
      const sup = rows[0];
      if (!sup || !(await verifyPassword(String(args.p_password || ""), sup.password_hash)))
        return { ok: false, error: "اليوزر أو الباسورد غلط" };
      return { ok: true, token: await newSession(db, sup.id), name: sup.name, username: sup.username };
    }
    case "register_supervisor": {
      const name = String(args.p_name || "").trim();
      const username = String(args.p_username || "").trim().toLowerCase();
      const password = String(args.p_password || "");
      if (name.length < 3) return { ok: false, error: "اكتب اسمك بالكامل" };
      if (!/^[a-z0-9_.]{3,30}$/.test(username))
        return { ok: false, error: "اليوزر حروف إنجليزي وأرقام بس، 3 حروف على الأقل" };
      if (password.length < 6) return { ok: false, error: "الباسورد 6 حروف على الأقل" };
      const exists = await db.execute("select 1 as x from supervisors where username = ?", [username]);
      if (exists.rows.length) return { ok: false, error: "اليوزر ده مستخدم، اختار غيره" };
      let ins;
      try {
        ins = await db.execute(
          "insert into supervisors (name, username, password_hash) values (?,?,?)",
          [name, username, await hashPassword(password)]);
      } catch (e) {
        if (/unique/i.test(e.message)) return { ok: false, error: "اليوزر ده مستخدم، اختار غيره" };
        throw e;
      }
      return { ok: true, token: await newSession(db, ins.lastId), name, username };
    }
    case "lookup_tech": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      const { rows } = await db.execute(
        "select code, name, mobile, governorate, centre, balance, gift_shares, gift_coupons from technicians where code = ?",
        [String(args.p_code || "").trim()]);
      const tech = rows[0];
      if (!tech) return { ok: false, error: "كود الفني مش موجود" };
      const op = (await db.execute(
        "select gift_code, op_number from operations where tech_code = ?", [tech.code])).rows[0];
      return { ok: true, tech, locked: !!op, lock: op || null };
    }
    case "lookup_gift": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      const { rows } = await db.execute(
        "select code, name, value, details from gifts where code = ?",
        [String(args.p_code || "").trim()]);
      if (!rows[0]) return { ok: false, error: "كود الهدية مش موجود" };
      return { ok: true, gift: rows[0] };
    }
    case "submit_gift": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      const techCode = String(args.p_tech_code || "").trim();
      const giftCode = String(args.p_gift_code || "").trim();
      const tech = (await db.execute(
        "select code, governorate, balance from technicians where code = ?", [techCode])).rows[0];
      if (!tech) return { ok: false, error: "كود الفني مش موجود" };
      const gift = (await db.execute(
        "select code, value from gifts where code = ?", [giftCode])).rows[0];
      if (!gift) return { ok: false, error: "كود الهدية مش موجود" };
      if (Number(gift.value) > Number(tech.balance))
        return { ok: false, error: "قيمة الهدية أكبر من رصيد الفني" };
      let ins;
      try {
        // Conditional insert re-checks balance atomically; UNIQUE(tech_code)
        // is the permanent lock and rejects concurrent duplicates.
        ins = await db.execute(
          `insert into operations (supervisor_id, supervisor_name, tech_code, governorate, gift_code)
           select ?, ?, t.code, t.governorate, g.code
           from technicians t, gifts g
           where t.code = ? and g.code = ? and g.value <= t.balance`,
          [sup.id, sup.name, techCode, giftCode]);
      } catch (e) {
        if (/unique/i.test(e.message)) {
          const op = (await db.execute(
            "select gift_code, op_number from operations where tech_code = ?", [techCode])).rows[0];
          return { ok: false, locked: true, error: "الفني ده اختار هديته خلاص",
                   gift_code: op?.gift_code, op_number: op?.op_number };
        }
        throw e;
      }
      if (!ins.affected) return { ok: false, error: "قيمة الهدية أكبر من رصيد الفني" };
      const opNumber = "ROXY-" + String(ins.lastId).padStart(4, "0");
      await db.execute("update operations set op_number = ? where id = ?", [opNumber, ins.lastId]);
      return { ok: true, op_number: opNumber, supervisor: sup.name,
               tech_code: tech.code, governorate: tech.governorate, gift_code: gift.code };
    }
    case "list_operations": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      const { rows } = await db.execute(
        `select o.op_number, o.supervisor_name as supervisor, o.tech_code,
                coalesce(t.name,'') as tech_name, o.governorate,
                coalesce(t.centre,'') as centre, o.gift_code, o.created_at
         from operations o left join technicians t on t.code = o.tech_code
         order by o.id`);
      return { ok: true, operations: rows };
    }
    default:
      return { ok: false, error: "طلب غير معروف" };
  }
}

// ---- Cloudflare Worker entry
export default {
  async fetch(req, env) {
    const allowed = env.ALLOWED_ORIGIN || "https://abooufm098.github.io";
    const origin = req.headers.get("origin") || "";
    const cors = {
      "Access-Control-Allow-Origin": origin === allowed ? origin : allowed,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Content-Type": "application/json; charset=utf-8",
    };
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (req.method !== "POST")
      return new Response(JSON.stringify({ ok: false, error: "POST بس" }), { status: 405, headers: cors });
    try {
      const { action, args } = await req.json();
      const result = await handle(action, args || {}, tursoDb(env.TURSO_URL, env.TURSO_TOKEN));
      return new Response(JSON.stringify(result), { headers: cors });
    } catch (e) {
      console.error(e);
      return new Response(JSON.stringify({ ok: false, error: "مشكلة اتصال، حاول تاني" }),
        { status: 500, headers: cors });
    }
  },
};
