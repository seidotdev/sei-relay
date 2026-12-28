// The Worker with a ledger that is late with one answer to a request to take something, and that can ask
// every second who is blocked. Spaces can hear late of that too. The variables say what of it.
import Entry, { Ledger as InnerLedger, Space as InnerSpace } from "../../../sei-relay-worker/index.js";

export default Entry;

const wait = () => new Promise((over) => setTimeout(over, 3500));

export class Space extends InnerSpace {
  constructor(state, env) {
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

export class Ledger extends InnerLedger {
  asked = 0;

  constructor(state, env) {
    super(state, env);
    this.storage = state.storage;
    this.how = env;
  }

  async fetch(request) {
    const { LATE, DONE_FIRST, ANSWER } = this.how;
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
      await this.storage.setAlarm(Date.now() + 1000);
    }
    return done;
  }
}
