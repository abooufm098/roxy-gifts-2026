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
// Tier rules (Mohamed): قبلي by أسهم الهدايا 2000-11999 tier1, 12000-187000 tier2.
// بحري by النقاط 15-315 tier1 (برونزي/فضي), 316+ tier2 (دهبي/ماسي).
// Tier1: full gift OR full coupons. Tier2: full gift OR 50% gift + 50% coupons.
export function tierOf(shares, region) {
  const n = Number(shares) || 0;
  if (region === "بحري") {
    if (n >= 15 && n <= 315) return 1;
    if (n >= 316) return 2;
    return 0;
  }
  if (n >= 2000 && n <= 11999) return 1;
  if (n >= 12000 && n <= 187000) return 2;
  return 0;
}
async function sessionSupervisor(db, token) {
  if (!token) return null;
  const { rows } = await db.execute(
    `select s.id, s.name, s.username from sessions ss
     join supervisors s on s.id = ss.supervisor_id
     where ss.token = ? and ss.expires_at > ?`,
    [String(token), new Date().toISOString()]);
  return rows[0] || null;
}
// ---- Technician data update (ID card OCR on device; image never sent).
// Stores national_id + id_name in SEPARATE columns; technicians.name is
// NEVER touched by this flow (Mohamed's explicit order 2026-12-30).
let techIdColsReady = false;
async function ensureTechIdCols(db) {
  if (techIdColsReady) return;
  for (const col of ["national_id text", "id_name text", "id_updated_by text", "id_updated_at text"]) {
    try { await db.execute(`alter table technicians add column ${col}`); }
    catch (e) { if (!/duplicate column/i.test(e.message)) throw e; }
  }
  await db.execute(`create table if not exists technician_updates(
    id integer primary key autoincrement, tech_code text not null,
    id_name text, national_id_last4 text, updated_by text,
    created_at text default (datetime('now')))`);
  techIdColsReady = true;
}
const GOV_CODES = new Set(["01","02","03","04","11","12","13","14","15","16","17","18","19","21","22","23","24","25","26","27","28","29","31","32","33","34","35","88"]);
export function validNationalId(nid) {
  if (!/^[23]\d{13}$/.test(nid)) return false;
  const year = (nid[0] === "2" ? 1900 : 2000) + Number(nid.slice(1, 3));
  const month = Number(nid.slice(3, 5)), day = Number(nid.slice(5, 7));
  const d = new Date(Date.UTC(year, month - 1, day));
  if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day) return false;
  if (d.getTime() > Date.now()) return false;
  return GOV_CODES.has(nid.slice(7, 9));
}
const maskNid = (nid) => nid ? "**********" + String(nid).slice(-4) : null;
async function newSession(db, supervisorId) {
  const token = crypto.randomUUID();
  const expires = new Date(Date.now() + 12 * 3600 * 1000).toISOString();
  await db.execute("insert into sessions (token, supervisor_id, expires_at) values (?,?,?)",
    [token, supervisorId, expires]);
  return token;
}


export async function handle(action, args = {}, db, env = {}) {
  switch (action) {
    case "login_supervisor": {
      const username = String(args.p_username || "").trim().toLowerCase();
      const { rows } = await db.execute(
        "select id, name, username, password_hash from supervisors where username = ?", [username]);
      const sup = rows[0];
      if (!sup || !(await verifyPassword(String(args.p_password || ""), sup.password_hash)))
        return { ok: false, error: "اليوزر أو الباسورد غلط" };
      return { ok: true, token: await newSession(db, sup.id), name: sup.name, username: sup.username, is_admin: sup.username === "mohamed" };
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
      return { ok: true, token: await newSession(db, ins.lastId), name, username, is_admin: username === "mohamed" };
    }
    case "lookup_tech": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      await ensureTechIdCols(db);
      const { rows } = await db.execute(
        "select code, name, mobile, governorate, centre, balance, gift_shares, gift_coupons, region, national_id, id_name from technicians where code = ?",
        [String(args.p_code || "").trim()]);
      const row = rows[0];
      if (!row) return { ok: false, error: "كود الفني مش موجود" };
      const { national_id, ...rest } = row;
      const tech = { ...rest, national_id_masked: maskNid(national_id), updated: !!national_id };
      const op = (await db.execute(
        "select gift_code, choice_type, coupons_count, op_number from operations where tech_code = ?", [tech.code])).rows[0];
      return { ok: true, tech, locked: !!op, lock: op || null };
    }
    case "lookup_gift": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      const { rows } = await db.execute(
        "select code, name, value, coupon_price, details, region from gifts where region = ? and code = ?",
        [String(args.p_region || "قبلي").trim(), String(args.p_code || "").trim()]);
      if (!rows[0]) return { ok: false, error: "كود الهدية مش موجود" };
      return { ok: true, gift: rows[0] };
    }
    case "submit_gift": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      const techCode = String(args.p_tech_code || "").trim();
      const giftCode = String(args.p_gift_code || "").trim();
      const choice = String(args.p_choice || "gift").trim(); // gift | coupons | half
      const tech = (await db.execute(
        "select code, governorate, balance, gift_shares, gift_coupons, region from technicians where code = ?",
        [techCode])).rows[0];
      if (!tech) return { ok: false, error: "كود الفني مش موجود" };
      const existing = (await db.execute(
        "select gift_code, choice_type, coupons_count, op_number from operations where tech_code = ?",
        [techCode])).rows[0];
      if (existing) return { ok: false, locked: true, error: "الفني ده اختار هديته خلاص",
        gift_code: existing.gift_code, choice_type: existing.choice_type,
        coupons_count: existing.coupons_count, op_number: existing.op_number };
      const tier = tierOf(tech.gift_shares, tech.region);
      if (!tier) return { ok: false, error: tech.region === "بحري" ? "النقاط أقل من 15، مفيش كوبونات" : (Number(tech.gift_shares) < 2000 ? "أسهم الهدايا أقل من 2000، مفيش كوبونات" : "أسهم الهدايا خارج الشرائح، كلم محمد") };
      const totalCoupons = Number(tech.gift_coupons) || 0;
      let couponsCount = 0, gift = null, maxGiftPrice = 0;
      if (tier === 1 && choice === "coupons") {
        couponsCount = totalCoupons;
      } else if (choice === "gift") {
        maxGiftPrice = totalCoupons;
      } else if (tier === 2 && choice === "half") {
        maxGiftPrice = Math.floor(totalCoupons / 2);
        couponsCount = Math.ceil(totalCoupons / 2);
      } else {
        return { ok: false, error: "الاختيار ده مش متاح لشريحة الفني" };
      }
      if (choice !== "coupons") {
        gift = (await db.execute(
          "select code, value, coupon_price from gifts where region = ? and code = ?", [tech.region || "قبلي", giftCode])).rows[0];
        if (!gift) return { ok: false, error: "كود الهدية مش موجود" };
        if (!Number(gift.coupon_price))
          return { ok: false, error: "الهدية دي مش متسعرة بالكوبونات، كلم محمد" };
        if (Number(gift.coupon_price) > maxGiftPrice)
          return { ok: false, error: "سعر الهدية بالكوبونات أكبر من المسموح للفني" };
      }
      let ins;
      try {
        // Conditional insert re-checks tier caps atomically; UNIQUE(tech_code)
        // is the permanent lock and rejects concurrent duplicates.
        ins = await db.execute(
          `insert into operations (supervisor_id, supervisor_name, tech_code, governorate, gift_code, choice_type, coupons_count)
           select ?, ?, t.code, t.governorate, ?, ?, ?
           from technicians t
           where t.code = ? and t.gift_shares = ? and t.gift_coupons = ?`,
          [sup.id, sup.name, gift ? gift.code : null, choice, couponsCount,
           techCode, Number(tech.gift_shares), totalCoupons]);
      } catch (e) {
        if (/unique/i.test(e.message)) {
          const op = (await db.execute(
            "select gift_code, choice_type, coupons_count, op_number from operations where tech_code = ?",
            [techCode])).rows[0];
          return { ok: false, locked: true, error: "الفني ده اختار هديته خلاص",
                   gift_code: op?.gift_code, choice_type: op?.choice_type,
                   coupons_count: op?.coupons_count, op_number: op?.op_number };
        }
        throw e;
      }
      if (!ins.affected) return { ok: false, error: "بيانات الفني اتغيرت، حاول تاني" };
      const opNumber = "ROXY-" + String(ins.lastId).padStart(4, "0");
      await db.execute("update operations set op_number = ? where id = ?", [opNumber, ins.lastId]);
      return { ok: true, op_number: opNumber, supervisor: sup.name,
               tech_code: tech.code, governorate: tech.governorate,
               gift_code: gift ? gift.code : null, choice_type: choice,
               coupons_count: couponsCount };
    }
    case "list_operations": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      const { rows } = await db.execute(
        `select o.op_number, o.supervisor_name as supervisor, o.tech_code,
                coalesce(t.name,'') as tech_name, o.governorate,
                coalesce(t.centre,'') as centre, coalesce(t.region,'قبلي') as region, o.gift_code, o.choice_type, o.coupons_count, o.created_at
         from operations o left join technicians t on t.code = o.tech_code
         order by o.id`);
      return { ok: true, operations: rows };
    }
    case "admin_users": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      if (sup.username !== "mohamed") return { ok: false, error: "اللوحة دي للأدمن بس" };
      const users = (await db.execute(
        `select s.name, s.username, s.created_at,
                count(o.id) as ops_count, max(o.created_at) as last_op
         from supervisors s left join operations o on o.supervisor_id = s.id
         group by s.id order by s.id`)).rows;
      const stats = (await db.execute(
        `select t.region, count(*) as techs,
                sum(case when o.id is not null then 1 else 0 end) as done
         from technicians t left join operations o on o.tech_code = t.code
         group by t.region`)).rows;
      const govs = (await db.execute(
        `select t.region, t.governorate, count(*) as techs,
                sum(case when o.id is not null then 1 else 0 end) as done
         from technicians t left join operations o on o.tech_code = t.code
         group by t.region, t.governorate
         order by t.region, t.governorate`)).rows;
      return { ok: true, users, stats, govs };
    }
    case "check_report": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      await db.execute(`create table if not exists entry_reports(report text primary key, entry_number text)`);
      const dup = await db.execute("select entry_number from entry_reports where report = ?", [String(args.report || "")]);
      return { ok: true, exists: dup.rows.length > 0, entry_number: dup.rows[0]?.entry_number || null };
    }
    case "submit_entry": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      const d = args.data || {};
      d.rep = sup.name;
      if (d.fields) d.fields.rep = sup.name;
      const req = [["report","رقم البلاغ"],["techname","اسم الفني"],["techphone","رقم الفني"],["gov","المحافظة"],["centre","المركز"],["date","التاريخ"],["project","اسم المشروع"],["area","المنطقة"],["company","اسم الشركة"],["engineer","المهندس المسؤول"],["mobile","رقم الموبايل"],["floors","الدور"]];
      for (const [k, name] of req) if (!String(d[k] ?? "").trim()) return { ok: false, error: "اكتب " + name + " الأول" };
      await db.execute(`create table if not exists entry_reports(report text primary key, entry_number text)`);
      if (d.report) {
        const dup = await db.execute("select entry_number from entry_reports where report = ?", [String(d.report)]);
        if (dup.rows.length) return { ok: false, error: "رقم البلاغ ده اتسجل قبل كده (" + dup.rows[0].entry_number + ")" };
      }
      await db.execute(`create table if not exists entries(
        id integer primary key autoincrement, entry_number text, data text not null,
        created_at text default (datetime('now')))`);
      const ins = await db.execute("insert into entries(data) values (?)", [JSON.stringify(d)]);
      const num = "ENTRY-" + String(ins.lastId).padStart(4, "0");
      await db.execute("update entries set entry_number = ? where id = ?", [num, ins.lastId]);
      if (d.report) await db.execute("insert or ignore into entry_reports(report, entry_number) values (?, ?)", [String(d.report), num]);
      return { ok: true, entry_number: num };
    }
    case "list_entries": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      await db.execute(`create table if not exists entries(
        id integer primary key autoincrement, entry_number text, data text not null,
        created_at text default (datetime('now')))`);
      const { rows } = await db.execute("select entry_number, data, created_at from entries order by id");
      return { ok: true, entries: rows };
    }
    case "lookup_tech_update": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      await ensureTechIdCols(db);
      const { rows } = await db.execute(
        "select code, name, governorate, centre, region, national_id, id_name, id_updated_by, id_updated_at from technicians where code = ?",
        [String(args.p_code || "").trim()]);
      const t = rows[0];
      if (!t) return { ok: false, error: "كود الفني مش موجود" };
      return { ok: true, tech: { code: t.code, name: t.name, governorate: t.governorate,
        centre: t.centre, region: t.region, id_name: t.id_name || null,
        national_id_masked: maskNid(t.national_id), updated: !!t.national_id,
        id_updated_by: t.id_updated_by || null, id_updated_at: t.id_updated_at || null } };
    }
    case "ocr_card": {
      if (!(await sessionSupervisor(db, args.p_token))) return SESSION_ERR;
      if (!env.GEMINI_API_KEY) return { ok:false, error:"قراءة البطاقة لسه ما اتفعلتش" };
      const img=String(args.p_image||"");
      if(img.length<1000||img.length>4000000) return { ok:false, error:"الصورة مش واضحة، صوّر تاني" };
      const models=["gemini-3.5-flash-lite","gemini-3.8-flash"];
      for(const model of models){
        try{
          const r=await fetch("https://generativelanguage.googleapis.com/v1beta/models/"+model+":generateContent",{
            method:"POST",headers:{"Content-Type":"application/json","x-goog-api-key":env.GEMINI_API_KEY},
            body:JSON.stringify({contents:[{parts:[
              {text:"دي صورة وجه بطاقة رقم قومي مصرية. اقرأ الاسم الكامل والرقم القومي 14 رقم. رد JSON بس: {\"name\":\"الاسم\",\"nid\":\"14 رقم\"}. لو مش واضحة رد {\"name\":\"\",\"nid\":\"\"}"},
              {inline_data:{mime_type:"image/jpeg",data:img}}]}],
              generationConfig:{temperature:0,responseMimeType:"application/json"}})});
          if(r.status===429) continue;
          if(!r.ok) continue;
          const j=await r.json();
          const txt=j.candidates?.[0]?.content?.parts?.map(x=>x.text||"").join("")||"";
          const out=JSON.parse(txt);
          const nid=String(out.nid||"").replace(/\D/g,"");
          const name=String(out.name||"").trim();
          if(name&&validNationalId(nid)) return {ok:true,name,nid,model};
        }catch(e){}
      }
      return { ok:false, error:"ما قدرتش أقرأ البطاقة، صوّرها أوضح أو جرّب بكرة" };
    }
    case "save_tech_update": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      await ensureTechIdCols(db);
      const techCode = String(args.p_tech_code || "").trim();
      const nid = String(args.p_national_id || "").replace(/[\s-]/g, "");
      const idName = String(args.p_id_name || "").trim().replace(/\s+/g, " ");
      if (!validNationalId(nid)) return { ok: false, error: "الرقم القومي مش صحيح، راجعه (14 رقم)" };
      if (!/^[\u0600-\u06FF ]+$/.test(idName) || idName.split(" ").length < 2)
        return { ok: false, error: "الاسم من البطاقة ناقص، راجعه" };
      const tech = (await db.execute("select code from technicians where code = ?", [techCode])).rows[0];
      if (!tech) return { ok: false, error: "كود الفني مش موجود" };
      const dup = (await db.execute(
        "select code from technicians where national_id = ? and code <> ?", [nid, techCode])).rows[0];
      if (dup) return { ok: false, error: "الرقم القومي ده متسجل لفني تاني (كود " + dup.code + ")" };
      // Only the ID columns are written; technicians.name is never touched.
      await db.execute(
        "update technicians set national_id = ?, id_name = ?, id_updated_by = ?, id_updated_at = datetime('now') where code = ?",
        [nid, idName, sup.name, techCode]);
      await db.execute(
        "insert into technician_updates (tech_code, id_name, national_id_last4, updated_by) values (?,?,?,?)",
        [techCode, idName, nid.slice(-4), sup.name]);
      return { ok: true, tech_code: techCode, national_id_masked: maskNid(nid), updated_by: sup.name };
    }
    case "admin_updates": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup) return SESSION_ERR;
      if (sup.username !== "mohamed") return { ok: false, error: "اللوحة دي للأدمن بس" };
      await ensureTechIdCols(db);
      const stats = (await db.execute(
        `select region, count(*) as techs,
                sum(case when national_id is not null then 1 else 0 end) as updated
         from technicians group by region`)).rows;
      const recent = (await db.execute(
        `select tech_code, id_name, national_id_last4, updated_by, created_at
         from technician_updates order by id desc limit 50`)).rows;
      return { ok: true, stats, recent };
    }
    case "sync_alert_test": {
      // Admin-only: exercise the KV failure counter/email path with a
      // simulated sync result (reconciled into source 2026-12-30 so a Git
      // deploy no longer drops it).
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup || sup.username !== "mohamed") return { ok: false, error: "للأدمن بس" };
      const fail = args.p_mode !== "ok";
      return runSyncWithAlert(db, env, fetch, Date.now(),
        async () => { if (fail) throw new Error("sync_alert_test simulated failure"); return {}; });
    }
    case "sync_now": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup || !["mohamed", "sheet_sync"].includes(sup.username)) return { ok: false, error: "للأدمن بس" };
      try { return { ok: true, sync: await syncAll(db, env, fetch, { badSecret: !!args.bad_secret }) }; }
      catch (e) { return { ok: false, error: String(e.message || e) }; }
    }
    case "sync_status": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup || !["mohamed", "sheet_sync"].includes(sup.username)) return { ok: false, error: "للأدمن بس" };
      const { rows } = await db.execute("select key, last_id from sync_state");
      return { ok: true, cursors: rows };
    }
    case "sync_seed": {
      const sup = await sessionSupervisor(db, args.p_token);
      if (!sup || sup.username !== "mohamed") return { ok: false, error: "للأدمن بس" };
      await db.execute(`create table if not exists entries(id integer primary key autoincrement, entry_number text, data text not null, created_at text default (datetime('now')))`);
      for (const [key, table] of [["entries", "entries"], ["operations", "operations"]]) {
        const m = (await db.execute(`select coalesce(max(id),0) as m from ${table}`)).rows[0].m;
        await db.execute("insert into sync_state(key,last_id) values(?,?) on conflict(key) do update set last_id=excluded.last_id", [key, Number(m)]);
      }
      const { rows } = await db.execute("select key, last_id from sync_state");
      return { ok: true, cursors: rows };
    }
    default:
      return { ok: false, error: "طلب غير معروف" };
  }
}


// ---- Sheet sync (no AI): scheduled every 15 min, cursor in Turso sync_state,
// appends via Apps Script Web App (secret-checked, LockService + ID dedupe).
// Cursor advances ONLY after the whole append succeeds.
const ENTRY_HEADERS = ["رقم الإدخال", "رقم البلاغ", "اسم المندوب", "كود الفني", "اسم الفني", "رقم الفني", "المحافظة", "المركز", "التاريخ والوقت", "التاريخ", "عدد الشهادات", "رقم الضمان من", "رقم الضمان إلى", "اسم المشروع", "المنطقة", "اسم الشركة", "المهندس المسؤول", "رقم الموبايل", "الدور", "عدد حمامات", "عدد مطابخ", "عدد صواعد", "داخلي: متر مواسير 25 مم", "داخلي: طبة اختبار لحام", "داخلي: كوع 45 لحام", "داخلي: كوع لحام", "داخلي: جلبة لحام", "داخلي: كرنك لحام", "داخلي: مشترك لحام", "داخلي: كوع نحاس", "داخلي: مشترك نحاس", "داخلي: جلبة ذكر نحاس", "داخلي: جلبة سن انثى نحاس", "داخلي: مسطرة خلاط", "داخلي: محبس دفن", "داخلي: محبس لاكورين 25", "داخلي: محبس الماني", "داخلي: مشترك صليبة لحام 25", "داخلي: كوع سبيل لحام 25", "داخلي: بيبة pp", "داخلي: مواسير 50 مم pp", "داخلي: ياردة 50 مم 50 سم pp", "داخلي: ياردة 50 مم 75 سم pp", "داخلي: ياردة 50 مم 150 سم pp", "داخلي: كوع 87.50 50 مم pp", "داخلي: كوع 45 50 مم pp", "داخلي: مشترك 45 50 مم pp", "داخلي: جلبة 50 مم pp", "داخلي: سيفون pp", "داخلي: مسلوب pp", "داخلي: شحم نباتي PP", "داخلي: عزل اسمنتي", "داخلي: متر مواسير", "داخلي: طبة اختبار لحام", "داخلي: كوع 45 لحام", "داخلي: كوع لحام", "داخلي: جلبة لحام", "داخلي: كرنك لحام", "داخلي: مشترك لحام", "داخلي: كوع نحاس", "داخلي: مشترك نحاس", "داخلي: جلبة ذكر نحاس", "داخلي: جلبة سن انثى نحاس", "داخلي: مسطرة خلاط", "داخلي: محبس دفن", "داخلي: محبس لاكورين 25", "داخلي: متر مواسير 1.50 او 2 او 3", "داخلي: بيبة", "داخلي: كوع صرف", "داخلي: كوع بانيو او جلبة سن", "داخلي: مجمع الصرف", "داخلي: سيفون", "داخلي: متر مواسير 1", "داخلي: مشترك 1.5 او 2", "داخلي: لصق", "خارجي: متر مواسير 25", "خارجي: متر مواسير 32", "خارجي: متر مواسير 50", "خارجي: متر مواسير 63", "خارجي: محبس لاكورين 25", "خارجي: محبس لاكورين 32", "خارجي: محبس لاكورين 50", "خارجي: محبس لاكورين 63", "خارجي: كوع لحام 25 او 32", "خارجي: كوع لحام 50", "خارجي: كوع لحام 63", "خارجي: مشترك لحام 25 او 32", "خارجي: مشترك لحام 50", "خارجي: مشترك لحام 63", "خارجي: طبة كاب 25 او 32", "خارجي: طبة كاب 50", "خارجي: طبة كاب 63", "خارجي: جلبة لحام 25 او 32", "خارجي: جلبة لحام 50", "خارجي: جلبة لحام 63", "خارجي: جلبة سن 25 او 32", "خارجي: جلبة سن 50", "خارجي: جلبة سن 63", "خارجي: مشترك نقاص 32", "خارجي: مشترك نقاص 50", "خارجي: بطارية", "خارجي: لاكور تجميع 25", "خارجي: لاكور تجميع 32", "خارجي: لاكور تجميع 50", "خارجي: لاكور تجميع 63", "خارجي: مواسير 75 مم pp", "خارجي: مواسير 110 مم pp", "خارجي: ياردة 110 مم 50 سم pp", "خارجي: مشترك 50/110 مم pp", "خارجي: مشترك 75/110 pp", "خارجي: مشترك 110 بباب pp", "خارجي: مشترك 110 pp", "خارجي: جلبة 110 pp", "خارجي: جلبة 75 pp", "خارجي: كوع 87.50 بباب 110 pp", "خارجي: كوع عادة بباب 75 pp", "خارجي: مسلوب 50/110 pp", "خارجي: مسلوب 75/110 pp", "خارجي: طبة تسليك pp", "خارجي: متر مواسير 25", "خارجي: متر مواسير 32", "خارجي: متر مواسير 50", "خارجي: متر مواسير 63", "خارجي: محبس لاكورين 25", "خارجي: محبس لاكورين 32", "خارجي: محبس لاكورين 50", "خارجي: محبس لاكورين 63", "خارجي: كوع لحام 25 او 32", "خارجي: كوع لحام 50", "خارجي: كوع لحام 63", "خارجي: مشترك لحام 25 او 32", "خارجي: مشترك لحام 50", "خارجي: مشترك لحام 63", "خارجي: طبة كاب 25 او 32", "خارجي: طبة كاب 50", "خارجي: طبة كاب 63", "خارجي: جلبة لحام 25 او 32", "خارجي: جلبة لحام 50", "خارجي: جلبة لحام 63", "خارجي: جلبة سن 25 او 32", "خارجي: جلبة سن 50", "خارجي: جلبة سن 63", "خارجي: مشترك نقاص 32", "خارجي: مشترك نقاص 50", "خارجي: متر مواسير 2 او 3", "خارجي: متر مواسير 4", "خارجي: متر مواسير 6", "خارجي: 32 مم متر مواسير", "خارجي: كوع 2 او 3", "خارجي: كوع 4", "خارجي: كوع بباب 2 او 3", "خارجي: كوع بباب 4", "خارجي: مشترك 2 بباب او 3", "خارجي: مشترك 2 او 3", "خارجي: مشترك 4", "خارجي: مشترك 4 بباب", "خارجي: مشترك 4 مسلوب", "خارجي: مشترك بباب 6 مسلوب", "خارجي: مشترك 6", "خارجي: مشترك بباب 6", "خارجي: جلبة 2 او 3", "خارجي: جلبة 4", "خارجي: جلبة 6", "خارجي: طبة كاب/طبة تسليك 3 او 4", "خارجي: طبة كاب/طبة تسليك 6", "خارجي: جرجوري مطر 3 او 4", "خارجي: صليبة 3 او 4", "خارجي: كوع 6", "خارجي: كوع بباب 6"];
function cairoStamp(created) {
  if (!created) return "";
  const d = new Date(String(created).replace(" ", "T") + (String(created).includes("Z") ? "" : "Z"));
  if (isNaN(d)) return String(created);
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-CA", { timeZone: "Africa/Cairo",
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
    second: "2-digit", hour12: false }).formatToParts(d).map(x => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
}
function entryRow(e) {
  let data = {};
  try { data = typeof e.data === "string" ? JSON.parse(e.data) : (e.data || {}); } catch {}
  const f = data.fields || {};
  const fv = (k) => { const v = f[k] ?? data[k] ?? ""; return v === null ? "" : v; };
  const base = { "رقم الإدخال": e.entry_number, "رقم البلاغ": fv("report"), "اسم المندوب": fv("rep"),
    "كود الفني": fv("tech"), "اسم الفني": fv("techname"), "رقم الفني": fv("techphone"),
    "المحافظة": fv("gov"), "المركز": fv("centre"), "التاريخ والوقت": cairoStamp(e.created_at),
    "التاريخ": fv("date"), "عدد الشهادات": fv("wcount"), "رقم الضمان من": fv("wfrom"),
    "رقم الضمان إلى": fv("wto"), "اسم المشروع": fv("project"), "المنطقة": fv("area"),
    "اسم الشركة": fv("company"), "المهندس المسؤول": fv("engineer"), "رقم الموبايل": fv("mobile"),
    "الدور": fv("floors"), "عدد حمامات": fv("bath"), "عدد مطابخ": fv("kitchen"), "عدد صواعد": fv("risers") };
  const dakhli = data.dakhli || {}, khariji = data.khariji || {};
  return ENTRY_HEADERS.map(h => h in base ? base[h]
    : h.startsWith("داخلي: ") ? (dakhli[h.slice(7)] ?? "")
    : h.startsWith("خارجي: ") ? (khariji[h.slice(7)] ?? "") : "");
}
function opRow(o) {
  const stamp = cairoStamp(o.created_at);
  const [date, time] = stamp.includes(" ") ? stamp.split(" ") : [stamp, ""];
  return [o.tech_code || "", o.tech_name || "", o.centre || "", o.governorate || "",
    o.choice_type === "coupons" ? "" : (o.gift_code || ""),
    o.coupons_count ? o.coupons_count : "", o.supervisor || "", o.op_number, date, time,
    o.id_name || "", o.national_id ? String(o.national_id) : ""]; // cols 11-12: الاسم المحدث، الرقم القومي
}
export async function syncAll(db, env, fetchFn = fetch, opts = {}) {
  await ensureTechIdCols(db); // id_name/national_id cols for ops sheet sync
  await db.execute(`create table if not exists sync_state(key text primary key, last_id integer not null default 0)`);
  await db.execute(`create table if not exists entries(id integer primary key autoincrement, entry_number text, data text not null, created_at text default (datetime('now')))`);
  const results = {};
  const jobs = [
    { key: "entries", sheetId: env.SYNC_ENTRIES_SHEET,
      sql: "select id, entry_number, data, created_at from entries where id > ? order by id limit 500",
      batches: (rows) => [{ tab: "الورقة1", idCol: 1, rows: rows.map(entryRow) }] },
    { key: "operations", sheetId: env.SYNC_OPS_SHEET,
      sql: `select o.id, o.op_number, o.supervisor_name as supervisor, o.tech_code,
              coalesce(t.name,'') as tech_name, o.governorate, coalesce(t.centre,'') as centre,
              coalesce(t.region,'قبلي') as region, o.gift_code, o.choice_type, o.coupons_count, o.created_at,
              coalesce(t.id_name,'') as id_name, coalesce(t.national_id,'') as national_id
            from operations o left join technicians t on t.code = o.tech_code
            where o.id > ? order by o.id limit 500`,
      batches: (rows) => ["قبلي", "بحري"].map(tab => ({ tab, idCol: 8,
        rows: rows.filter(o => (o.region === "بحري" ? "بحري" : "قبلي") === tab).map(opRow) }))
        .filter(b => b.rows.length) },
  ];
  for (const job of jobs) {
    const cur = (await db.execute("select last_id from sync_state where key = ?", [job.key])).rows[0];
    const cursor = cur ? Number(cur.last_id) : 0;
    const { rows } = await db.execute(job.sql, [cursor]);
    if (!rows.length) { results[job.key] = { added: 0, cursor }; continue; }
    const r = await fetchFn(env.SHEET_WEBAPP_URL, { method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: opts.badSecret ? "wrong" : env.SHEET_SECRET,
        sheetId: job.sheetId, batches: job.batches(rows) }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) throw new Error("sheet append failed for " + job.key + ": " + (j.error || r.status));
    const maxId = Math.max(...rows.map(x => Number(x.id)));
    await db.execute("insert into sync_state(key,last_id) values(?,?) on conflict(key) do update set last_id=excluded.last_id",
      [job.key, maxId]);
    results[job.key] = { added: j.added, skipped: j.skipped, cursor: maxId };
  }
  return results;
}

// ---- Sync failure alert: 2 consecutive failures -> one email alert,
// at most one per 6h while failing; success resets the counter.
// Counter state lives in Workers KV (binding SYNC_STATE), NOT Turso:
// if Turso itself is down the Worker must still count failures and alert.
// Falls back to Turso sync_state only when no KV binding exists (local tests).
async function syncStateGet(db, env, key) {
  if (env && env.SYNC_STATE) return Number(await env.SYNC_STATE.get(key)) || 0;
  const { rows } = await db.execute("select last_id from sync_state where key = ?", [key]);
  return rows[0] ? Number(rows[0].last_id) : 0;
}
async function syncStateSet(db, env, key, value) {
  if (env && env.SYNC_STATE) { await env.SYNC_STATE.put(key, String(value)); return; }
  await db.execute("insert into sync_state(key,last_id) values(?,?) on conflict(key) do update set last_id=excluded.last_id",
    [key, value]);
}
export async function runSyncWithAlert(db, env, fetchFn = fetch, now = Date.now(), syncFn = syncAll) {
  try {
    const r = await syncFn(db, env, fetchFn);
    try { await syncStateSet(db, env, "fail_count", 0); } catch {}
    return { ok: true, sync: r };
  } catch (e) {
    console.error("sync failed", e);
    let alerted = false, failCount = null;
    try {
      failCount = (await syncStateGet(db, env, "fail_count")) + 1;
      await syncStateSet(db, env, "fail_count", failCount);
      const lastAlert = await syncStateGet(db, env, "last_alert_at");
      if (failCount >= 2 && now / 1000 - lastAlert >= 6 * 3600) {
        const when = cairoStamp(new Date(now).toISOString());
        const msg = `مزامنة شيت ROXY فشلت ${failCount} مرات ورا بعض\nالوقت: ${when} (القاهرة)\nالخطأ: ${String(e && e.message || e).slice(0, 300)}\nالصفوف في أمان، المؤشر ما بيتحركش غير بعد نجاح الإضافة، والمحاولة بتتكرر كل 15 دقيقة.`;
        const tr = await fetchFn(env.SHEET_WEBAPP_URL, { method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ secret: env.SHEET_SECRET, action: "alert",
            to: "abooufm098@gmail.com", subject: "⚠️ فشل مزامنة شيت ROXY", body: msg }) });
        const tj = await tr.json().catch(() => ({}));
        if (tr.ok && tj.ok) { await syncStateSet(db, env, "last_alert_at", Math.floor(now / 1000)); alerted = true; }
      }
    } catch (e2) { console.error("sync alert bookkeeping failed", e2); }
    return { ok: false, error: String(e && e.message || e), failCount, alerted };
  }
}

// ---- Cloudflare Worker entry
export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runSyncWithAlert(tursoDb(env.TURSO_URL, env.TURSO_TOKEN), env)
      .then(r => console.log("sync", JSON.stringify(r)))
      .catch(e => console.error("sync failed", e)));
  },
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
      const result = await handle(action, args || {}, tursoDb(env.TURSO_URL, env.TURSO_TOKEN), env);
      return new Response(JSON.stringify(result), { headers: cors });
    } catch (e) {
      console.error(e);
      return new Response(JSON.stringify({ ok: false, error: "مشكلة اتصال، حاول تاني" }),
        { status: 500, headers: cors });
    }
  },
};
