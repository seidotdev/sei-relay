// The Worker with a ledger that asks every second who is blocked, and Spaces that hear late of that.
import Entry, { Ledger as Inner, Space as InnerSpace } from "../../../sei-relay-worker/index.js";

export default Entry;

export class Space extends InnerSpace {
  async fetch(request) {
    if (request.url.endsWith("/block")) {
      await new Promise((heard) => setTimeout(heard, 3500));
    }
    return super.fetch(request);
  }
}

export class Ledger extends Inner {
  constructor(state, env) {
    super(state, env);
    this.storage = state.storage;
  }

  async alarm() {
    const done = await super.alarm();
    if ((await this.storage.getAlarm()) !== null) {
      await this.storage.setAlarm(Date.now() + 1000);
    }
    return done;
  }
}
