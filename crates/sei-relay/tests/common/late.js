// The Worker with a ledger that is late with one answer to a request to take something, and that can ask
// every second who is blocked. Spaces can hear late of that too. The variables say what of it.
import Entry, { Ledger as InnerLedger, Space as InnerSpace } from "../../../sei-relay-worker/index.js";

export default Entry;

// As if this many seconds had passed, and one more day each time after so many real ones.
let ahead = 0;
let daily = Infinity;
const RealDate = Date;
// There is no clock yet while this is loaded.
let began;
const days = () => (began ? Math.floor((RealDate.now() - began) / 1000 / daily) : 0);
globalThis.Date = class extends Date {
  constructor(...of) {
    super(...(of.length > 0 ? of : [Date.now()]));
  }

  static now() {
    return super.now() + (ahead + days() * 24 * 60 * 60) * 1000;
  }
};

const wait = () => new Promise((over) => setTimeout(over, 3500));

export class Space extends InnerSpace {
  constructor(state, env) {
    ahead = Number(env.AHEAD ?? 0);
    began ??= RealDate.now();
    daily = Number(env.A_DAY_EVERY ?? Infinity);
    super(state, env);
    this.how = env;
  }

  async fetch(request) {
    if (this.how.LATE_BLOCK && request.url.endsWith("/block")) {
      await wait();
    }
    return super.fetch(request);
  }
}

// What it has stored becomes what the first version stored.
const back = ({ sql }, env) => {
  const tables = sql.exec("SELECT name FROM sqlite_master WHERE name = 'present'").toArray();
  if (env.OLD && tables.length > 0) {
    sql.exec(`CREATE TABLE here (object TEXT PRIMARY KEY, account TEXT NOT NULL, day INTEGER NOT NULL)
      WITHOUT ROWID; INSERT INTO here SELECT * FROM present; DROP TABLE present`);
  }
};

export class Ledger extends InnerLedger {
  asked = 0;

  constructor(state, env) {
    back(state.storage, env);
    super(state, env);
    this.storage = state.storage;
    this.how = env;
  }

  async fetch(request) {
    const { LATE, DONE_FIRST, ANSWER, WHO } = this.how;
    if (WHO && request.url.endsWith("/accounts")) {
      return Response.json(this.storage.sql.exec("SELECT account FROM present").toArray());
    }
    if (this.how.BEFORE && request.url.endsWith("/take")) {
      const { here, ...take } = await request.json();
      return super.fetch(new Request(request.url, { method: "POST", body: JSON.stringify(take) }));
    }
    if (!request.url.endsWith("/take") || `${++this.asked}` !== LATE) {
      return super.fetch(request);
    }
    if (!DONE_FIRST) {
      await wait();
      return super.fetch(request);
    }
    const answer = await super.fetch(request);
    await wait();
    return ANSWER ? new Response(ANSWER) : answer;
  }

  async alarm() {
    const done = await super.alarm();
    if (this.how.QUICK && (await this.storage.getAlarm()) !== null) {
      await this.storage.setAlarm(RealDate.now() + 1000);
    }
    return done;
  }
}
